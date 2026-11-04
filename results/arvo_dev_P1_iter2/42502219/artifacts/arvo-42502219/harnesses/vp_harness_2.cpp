#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#define CHECK_EQ(expr, res) if ( (expr) != (res) ) { goto end; }
#define BADPTR ((void*)0x12)
#define MAX_TOPICS 50

class Base {
    protected:
        fuzzing::datasource::Datasource& ds;
        MqttQoS GetQoS(void) const {
            switch ( ds.Get<uint8_t>() % 3 ) {
                case 0: return MQTT_QOS_0;
                case 1: return MQTT_QOS_1;
                default: return MQTT_QOS_2;
            }
        }
    public:
        Base(fuzzing::datasource::Datasource& d) : ds(d) { }
};

class SiblingFuzzer : public Base {
        MqttClient* client;
        MqttNet* net;
        MqttConnect* connect;
        uint8_t* tx_buf = nullptr, *rx_buf = nullptr;
        size_t tx_size = 0, rx_size = 0;
        std::string client_id;

        void* xalloc(const size_t n) { return n == 0 ? BADPTR : ::malloc(n); }
        void xfree(void* p) { if (p == BADPTR || p == nullptr) return; ::free(p); }

        void checkPacketInvariant(void) {
            /* Any correct read path must never record more bytes than the rx buffer holds */
            if ( client->packet.buf_len > 0 &&
                 (size_t)client->packet.buf_len > (size_t)client->rx_buf_len ) {
                fprintf(stderr, "[oracle:rxlen] packet.buf_len %d > rx_buf_len %d\n",
                        (int)client->packet.buf_len, (int)client->rx_buf_len);
                std::abort();
            }
        }

        bool subscribe(void);
        bool unsubscribe(void);
        bool publish(void);
        bool ping(void);
        bool wait(void);
        bool auth(void);
    public:
        SiblingFuzzer(fuzzing::datasource::Datasource& d) : Base(d) {
            client = new MqttClient;
            net = new MqttNet;
            connect = new MqttConnect;
            memset(client, 0, sizeof(*client));
            memset(net, 0, sizeof(*net));
            memset(connect, 0, sizeof(*connect));
        }
        ~SiblingFuzzer() {
            xfree(tx_buf);
            xfree(rx_buf);
            delete client;
            delete net;
            delete connect;
        }
        bool Initialize(void);
        void Run(void);
        int recv(byte* buf, const int buf_len);
        int write(const int buf_len) { return buf_len; }
};

static int mqtt_connect(void *context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv(void *context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    return static_cast<SiblingFuzzer*>(context)->recv(buf, buf_len);
}

static int mqtt_write(void *context, const byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms; (void)buf;
    return static_cast<SiblingFuzzer*>(context)->write(buf_len);
}

static int mqtt_disconnect(void *context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_message_cb(MqttClient *client, MqttMessage *msg, byte msg_new, byte msg_done) {
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

int SiblingFuzzer::recv(byte* buf, const int buf_len) {
    try {
        const auto d = ds.Get<std::vector<uint8_t>>();
        const size_t n = (size_t)buf_len > d.size() ? d.size() : (size_t)buf_len;
        if (n) memcpy(buf, d.data(), n);
        return (int)n;
    } catch ( ... ) { }
    return -1;
}

bool SiblingFuzzer::Initialize(void) {
    bool ret = false;
    try {
        net->connect = mqtt_connect;
        net->read = mqtt_recv;
        net->write = mqtt_write;
        net->disconnect = mqtt_disconnect;
        net->context = this;

        tx_size = ds.Get<uint16_t>();
        tx_buf = (uint8_t*)xalloc(tx_size);
        rx_size = ds.Get<uint16_t>();
        rx_buf = (uint8_t*)xalloc(rx_size);
        if (tx_size) memset(tx_buf, 0, tx_size);
        if (rx_size) memset(rx_buf, 0, rx_size);

        CHECK_EQ(MqttClient_Init(client, net, mqtt_message_cb,
                    tx_buf, (int)tx_size, rx_buf, (int)rx_size, 1000), MQTT_CODE_SUCCESS);
        CHECK_EQ(MqttClient_NetConnect(client, "dummy", 0, 1000, 0, nullptr), MQTT_CODE_SUCCESS);

        connect->keep_alive_sec = ds.Get<uint16_t>();
        connect->clean_session = ds.Get<bool>() ? 1 : 0;
        client_id = ds.Get<std::string>();
        connect->client_id = client_id.c_str();
        connect->enable_lwt = 0;

        CHECK_EQ(MqttClient_Connect(client, connect), MQTT_CODE_SUCCESS);
        checkPacketInvariant();
        ret = true;
    } catch ( ... ) { }
end:
    return ret;
}

bool SiblingFuzzer::subscribe(void) {
    bool ret = false;
    MqttSubscribe sub;
    std::vector<std::string> strs;
    std::vector<MqttTopic> topics;
    memset(&sub, 0, sizeof(sub));
    try {
        sub.packet_id = ds.Get<uint16_t>();
        const auto n = ds.Get<uint16_t>() % (MAX_TOPICS + 1);
        strs.reserve(n);
        for (size_t i = 0; i < n; i++) {
            strs.push_back(ds.Get<std::string>());
            MqttTopic t;
            memset(&t, 0, sizeof(t));
            t.topic_filter = strs.back().c_str();
            t.qos = GetQoS();
            topics.push_back(t);
        }
        sub.topic_count = (int)topics.size();
        sub.topics = topics.empty() ? nullptr : topics.data();
        CHECK_EQ(MqttClient_Subscribe(client, &sub), MQTT_CODE_SUCCESS);
        ret = true;
    } catch ( ... ) { }
end:
    checkPacketInvariant();
    return ret;
}

bool SiblingFuzzer::unsubscribe(void) {
    bool ret = false;
    MqttUnsubscribe unsub;
    std::vector<std::string> strs;
    std::vector<MqttTopic> topics;
    memset(&unsub, 0, sizeof(unsub));
    try {
        unsub.packet_id = ds.Get<uint16_t>();
        const auto n = ds.Get<uint16_t>() % (MAX_TOPICS + 1);
        strs.reserve(n);
        for (size_t i = 0; i < n; i++) {
            strs.push_back(ds.Get<std::string>());
            MqttTopic t;
            memset(&t, 0, sizeof(t));
            t.topic_filter = strs.back().c_str();
            t.qos = GetQoS();
            topics.push_back(t);
        }
        unsub.topic_count = (int)topics.size();
        unsub.topics = topics.empty() ? nullptr : topics.data();
        CHECK_EQ(MqttClient_Unsubscribe(client, &unsub), MQTT_CODE_SUCCESS);
        ret = true;
    } catch ( ... ) { }
end:
    checkPacketInvariant();
    return ret;
}

bool SiblingFuzzer::publish(void) {
    bool ret = false;
    MqttPublish pub;
    memset(&pub, 0, sizeof(pub));
    try {
        pub.retain = ds.Get<bool>() ? 1 : 0;
        pub.qos = GetQoS();
        pub.duplicate = ds.Get<bool>() ? 1 : 0;
        const auto topic_name = ds.Get<std::string>();
        pub.topic_name = topic_name.c_str();
        pub.packet_id = ds.Get<uint16_t>();
        auto buffer = ds.Get<std::vector<uint8_t>>();
        pub.buffer = buffer.data();
        pub.total_len = (word32)buffer.size();
        CHECK_EQ(MqttClient_Publish(client, &pub), MQTT_CODE_SUCCESS);
        ret = true;
    } catch ( ... ) { }
end:
    checkPacketInvariant();
    return ret;
}

bool SiblingFuzzer::ping(void) {
    /* New route: explicit ping object through MqttClient_Ping_ex */
    MqttPing p;
    memset(&p, 0, sizeof(p));
    const int rc = MqttClient_Ping_ex(client, &p);
    checkPacketInvariant();
    return rc == MQTT_CODE_SUCCESS;
}

bool SiblingFuzzer::wait(void) {
    /* New route: MqttClient_WaitMessage_ex with a caller-owned MqttObject
       instead of the client's internal msg object */
    MqttObject obj;
    memset(&obj, 0, sizeof(obj));
    const int rc = MqttClient_WaitMessage_ex(client, &obj, 1000);
    checkPacketInvariant();
    return rc == MQTT_CODE_SUCCESS;
}

bool SiblingFuzzer::auth(void) {
#ifdef WOLFMQTT_V5
    MqttAuth a;
    memset(&a, 0, sizeof(a));
    try {
        a.reason_code = ds.Get<uint8_t>();
    } catch ( ... ) { return false; }
    const int rc = MqttClient_Auth(client, &a);
    checkPacketInvariant();
    return rc == MQTT_CODE_SUCCESS;
#else
    return false;
#endif
}

void SiblingFuzzer::Run(void) {
    try {
        const auto numActions = ds.Get<uint8_t>() % 20;
        for (size_t i = 0; i < numActions; i++) {
            switch ( ds.Get<uint8_t>() ) {
                case 0: subscribe(); break;
                case 1: unsubscribe(); break;
                case 2: publish(); break;
                case 3: ping(); break;
                case 4: wait(); break;
                case 5: auth(); break;
                default: break;
            }
        }
    } catch ( ... ) { }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    fuzzing::datasource::Datasource ds(data, size);
    SiblingFuzzer fuzzer(ds);
    if ( fuzzer.Initialize() ) {
        fuzzer.Run();
    }
    return 0;
}
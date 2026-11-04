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

/*
 * H2 route: MqttClient_WaitMessage -> WaitMessage_ex -> WaitType ->
 * HandlePacket(PUBLISH) -> DecodePacket -> MqttDecode_Publish ->
 * Publish_ReadPayload -> msg_cb, plus QoS>0 response encode/write.
 * The harness builds the PUBLISH container itself: it emits 0x30|flags,
 * the remaining-length varint, and the topic length, then splices
 * fuzz-chosen values into each of those fields.
 */

#define MAX_TOPICS 50

class Fuzzer;

static int g_cb_count = 0;

static bool in_range(const void* p, size_t n, const void* base, size_t blen) {
    uintptr_t a = (uintptr_t)p, lo = (uintptr_t)base, hi = lo + blen;
    if (a < lo || a > hi) return false;
    if (n > hi - a) return false;
    return true;
}

/* Oracle: whatever the decoder hands the application must lie inside rx_buf */
static int msg_cb(MqttClient* client, MqttMessage* msg, byte msg_new, byte msg_done) {
    (void)msg_done;
    g_cb_count++;
    if (client == NULL || msg == NULL || client->rx_buf == NULL) return MQTT_CODE_SUCCESS;
    size_t rxlen = (size_t)(client->rx_buf_len > 0 ? client->rx_buf_len : 0);
    if (msg->buffer != NULL && msg->buffer_len > 0) {
        if (!in_range(msg->buffer, msg->buffer_len, client->rx_buf, rxlen)) {
            fprintf(stderr, "[oracle:publish-payload-oob] buffer_len=%u exceeds rx_buf_len=%d\n",
                    (unsigned)msg->buffer_len, client->rx_buf_len);
            std::abort();
        }
    }
    if (msg_new && msg->topic_name != NULL && msg->topic_name_len > 0) {
        if (!in_range(msg->topic_name, msg->topic_name_len, client->rx_buf, rxlen)) {
            fprintf(stderr, "[oracle:publish-topic-oob] topic_name_len=%u exceeds rx_buf_len=%d\n",
                    (unsigned)msg->topic_name_len, client->rx_buf_len);
            std::abort();
        }
    }
    return MQTT_CODE_SUCCESS;
}

class Fuzzer {
    public:
        fuzzing::datasource::Datasource& ds;
        MqttClient* client = nullptr;
        MqttNet* net = nullptr;
        MqttConnect* connect = nullptr;
        uint8_t* tx_buf = nullptr;
        uint8_t* rx_buf = nullptr;
        size_t tx_size = 0, rx_size = 0;
        std::string client_id;
        std::vector<uint8_t> inject;
        size_t inject_pos = 0;

        Fuzzer(fuzzing::datasource::Datasource& d) : ds(d) {
            client = new MqttClient;
            net = new MqttNet;
            connect = new MqttConnect;
            memset(client, 0, sizeof(*client));
            memset(net, 0, sizeof(*net));
            memset(connect, 0, sizeof(*connect));
        }
        ~Fuzzer() {
            delete connect;
            delete net;
            delete client;
            ::free(tx_buf);
            ::free(rx_buf);
        }

        MqttQoS GetQoS(void) {
            switch (ds.Get<uint8_t>() % 3) {
                case 0: return MQTT_QOS_0;
                case 1: return MQTT_QOS_1;
                default: return MQTT_QOS_2;
            }
        }

        int recv(byte* buf, int buf_len) {
            if (buf_len <= 0) return 0;
            if (inject_pos < inject.size()) {
                size_t n = inject.size() - inject_pos;
                if (n > (size_t)buf_len) n = (size_t)buf_len;
                memcpy(buf, inject.data() + inject_pos, n);
                inject_pos += n;
                return (int)n;
            }
            try {
                const auto data = ds.GetData(0);
                if (data.empty()) return -1;
                size_t n = data.size() > (size_t)buf_len ? (size_t)buf_len : data.size();
                memcpy(buf, data.data(), n);
                return (int)n;
            } catch (...) {
                return -1;
            }
        }

        bool Initialize(void);
        void Run(void);
        void subscribe(void);
        void unsubscribe(void);
        void publish(void);
        void ping(void);
        void wait_ex(void);
        void wait_publish(void);
};

static int net_connect(void* ctx, const char* host, word16 port, int timeout_ms) {
    (void)ctx; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}
static int net_recv(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    return static_cast<Fuzzer*>(ctx)->recv(buf, buf_len);
}
static int net_write(void* ctx, const byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)buf; (void)timeout_ms;
    return buf_len;
}
static int net_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

bool Fuzzer::Initialize(void) {
    try {
        net->connect = net_connect;
        net->read = net_recv;
        net->write = net_write;
        net->disconnect = net_disconnect;
        net->context = this;

        tx_size = 2 + (ds.Get<uint16_t>() % 4096);
        rx_size = 2 + (ds.Get<uint16_t>() % 4096);
        tx_buf = (uint8_t*)::malloc(tx_size);
        rx_buf = (uint8_t*)::malloc(rx_size);
        memset(tx_buf, 0, tx_size);
        memset(rx_buf, 0, rx_size);

        client_id = ds.Get<std::string>();

        if (MqttClient_Init(client, net, msg_cb, tx_buf, (int)tx_size,
                            rx_buf, (int)rx_size, 1000) != MQTT_CODE_SUCCESS) {
            return false;
        }

        connect->client_id = client_id.c_str();
        connect->keep_alive_sec = ds.Get<uint16_t>();
        connect->clean_session = ds.Get<bool>() ? 1 : 0;
#ifdef WOLFMQTT_V5
        connect->protocol_level = ds.Get<bool>() ? 5 : 4;
#endif
        int rc = MqttClient_Connect(client, connect);
        (void)MqttClient_ReturnCodeToString(rc);
#ifdef WOLFMQTT_V5
        if (connect->ack.props != NULL) {
            MqttClient_PropsFree(connect->ack.props);
            connect->ack.props = NULL;
        }
#endif
        return true;
    } catch (...) {
        return false;
    }
}

void Fuzzer::subscribe(void) {
    std::vector<std::string> strs;
    std::vector<MqttTopic> topics;
    size_t n = ds.Get<uint16_t>() % (MAX_TOPICS + 1);
    strs.reserve(n);
    for (size_t i = 0; i < n; i++) {
        strs.push_back(ds.Get<std::string>());
        MqttTopic t;
        memset(&t, 0, sizeof(t));
        t.topic_filter = strs.back().c_str();
        t.qos = GetQoS();
        topics.push_back(t);
    }
    MqttTopic* arr = new MqttTopic[topics.size() ? topics.size() : 1];
    for (size_t i = 0; i < topics.size(); i++) arr[i] = topics[i];
    MqttSubscribe sub;
    memset(&sub, 0, sizeof(sub));
    sub.packet_id = ds.Get<uint16_t>();
    sub.topic_count = (int)topics.size();
    sub.topics = arr;
    MqttClient_Subscribe(client, &sub);
    delete[] arr;
}

void Fuzzer::unsubscribe(void) {
    std::vector<std::string> strs;
    std::vector<MqttTopic> topics;
    size_t n = ds.Get<uint16_t>() % (MAX_TOPICS + 1);
    strs.reserve(n);
    for (size_t i = 0; i < n; i++) {
        strs.push_back(ds.Get<std::string>());
        MqttTopic t;
        memset(&t, 0, sizeof(t));
        t.topic_filter = strs.back().c_str();
        t.qos = GetQoS();
        topics.push_back(t);
    }
    MqttTopic* arr = new MqttTopic[topics.size() ? topics.size() : 1];
    for (size_t i = 0; i < topics.size(); i++) arr[i] = topics[i];
    MqttUnsubscribe unsub;
    memset(&unsub, 0, sizeof(unsub));
    unsub.packet_id = ds.Get<uint16_t>();
    unsub.topic_count = (int)topics.size();
    unsub.topics = arr;
    MqttClient_Unsubscribe(client, &unsub);
    delete[] arr;
}

void Fuzzer::publish(void) {
    std::string topic = ds.Get<std::string>();
    std::vector<uint8_t> payload = ds.GetData(0);
    MqttPublish pub;
    memset(&pub, 0, sizeof(pub));
    pub.qos = GetQoS();
    pub.retain = ds.Get<bool>() ? 1 : 0;
    pub.duplicate = ds.Get<bool>() ? 1 : 0;
    pub.topic_name = topic.c_str();
    pub.packet_id = ds.Get<uint16_t>();
    pub.buffer = payload.empty() ? nullptr : payload.data();
    pub.total_len = (word32)payload.size();
    MqttClient_Publish(client, &pub);
}

void Fuzzer::ping(void) {
    MqttPing p;
    memset(&p, 0, sizeof(p));
    MqttClient_Ping_ex(client, &p);
}

void Fuzzer::wait_ex(void) {
    MqttObject obj;
    memset(&obj, 0, sizeof(obj));
    MqttClient_WaitMessage_ex(client, &obj, 1000);
}

/* New route: hand-built PUBLISH container fed through MqttClient_WaitMessage */
void Fuzzer::wait_publish(void) {
    const uint8_t flags = ds.Get<uint8_t>() & 0x0F;
    const bool honest = ds.Get<bool>();
    uint32_t remain = ds.Get<uint32_t>() & 0x0FFFFFFF;
    const uint16_t topic_len = ds.Get<uint16_t>();
    std::vector<uint8_t> body = ds.GetData(0);

    if (honest) {
        remain = (uint32_t)(2 + body.size());
        if (remain > 0x0FFFFFFF) remain = 0x0FFFFFFF;
    }

    inject.clear();
    inject_pos = 0;
    inject.push_back((uint8_t)(0x30 | flags));
    uint32_t x = remain;
    do {
        uint8_t b = x & 0x7F;
        x >>= 7;
        if (x) b |= 0x80;
        inject.push_back(b);
    } while (x);
    inject.push_back((uint8_t)(topic_len >> 8));
    inject.push_back((uint8_t)(topic_len & 0xFF));
    inject.insert(inject.end(), body.begin(), body.end());

    int rc = MqttClient_WaitMessage(client, 1000);
    (void)MqttClient_ReturnCodeToString(rc);
    (void)MqttPacket_TypeDesc(MQTT_PACKET_TYPE_PUBLISH);

    inject.clear();
    inject_pos = 0;
}

void Fuzzer::Run(void) {
    try {
        const size_t numActions = ds.Get<uint8_t>() % 20;
        for (size_t i = 0; i < numActions; i++) {
            switch (ds.Get<uint8_t>() % 6) {
                case 0: subscribe(); break;
                case 1: unsubscribe(); break;
                case 2: publish(); break;
                case 3: ping(); break;
                case 4: wait_ex(); break;
                case 5: wait_publish(); break;
            }
        }
    } catch (...) { }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;
    fuzzing::datasource::Datasource ds(data, size);
    Fuzzer f(ds);
    if (f.Initialize()) {
        f.Run();
    }
    return 0;
}
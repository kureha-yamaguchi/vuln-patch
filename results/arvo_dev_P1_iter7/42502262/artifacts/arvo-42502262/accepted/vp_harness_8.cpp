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
#define CHECK_NE(expr, res) if ( (expr) == (res) ) { goto end; }

#define MAX_TOPICS 50
#define BUF_SIZE 4096

/* Forward declaration of the fuzzer context so the C callbacks can call it. */
class wolfMQTTFuzzer;

static int mqtt_connect(void *context, const char* host, word16 port, int timeout_ms);
static int mqtt_recv(void *context, byte* buf, int buf_len, int timeout_ms);
static int mqtt_write(void *context, const byte* buf, int buf_len, int timeout_ms);
static int mqtt_disconnect(void *context);

class Base {
    protected:
        fuzzing::datasource::Datasource& ds;
        MqttQoS GetQoS(void) const;
    public:
        Base(fuzzing::datasource::Datasource& ds) : ds(ds) {}
        ~Base() {}
};

MqttQoS Base::GetQoS(void) const {
    switch ( ds.Get<uint8_t>() % 3 ) {
        case 0: return MQTT_QOS_0;
        case 1: return MQTT_QOS_1;
        case 2: return MQTT_QOS_2;
        default: return MQTT_QOS_0;
    }
}

class Topic : public Base {
    private:
        MqttTopic* topic;
        std::vector<std::string> strings;
    public:
        Topic(fuzzing::datasource::Datasource& ds) : Base(ds) { topic = new MqttTopic; }
        ~Topic() { delete topic; }
        bool Generate(void) {
            bool ret = false;
            memset(topic, 0, sizeof(*topic));
            strings.push_back( ds.Get<std::string>() );
            topic->topic_filter = strings.back().c_str();
            topic->qos = GetQoS();
            ret = true;
        end:
            return ret;
        }
        MqttTopic Get(void) { return *topic; }
};

class Topics : public Base {
    private:
        std::vector<Topic*> topics;
    public:
        Topics(fuzzing::datasource::Datasource& ds) : Base(ds) {}
        ~Topics() { for (auto& t : topics) delete t; }
        bool Generate(void) {
            bool ret = false;
            try {
                const auto numTopics = ds.Get<uint16_t>() % (MAX_TOPICS+1);
                for (size_t i = 0; i < numTopics; i++) {
                    topics.push_back(new Topic(ds));
                    CHECK_EQ(topics.back()->Generate(), true);
                }
                ret = true;
            } catch ( ... ) { }
        end:
            return ret;
        }
        MqttTopic* ToArray(void) {
            auto ret = new MqttTopic[topics.size() ? topics.size() : 1];
            for (size_t i = 0; i < Size(); i++) ret[i] = topics[i]->Get();
            return ret;
        }
        size_t Size(void) const { return topics.size(); }
};

class wolfMQTTFuzzer : public Base {
        MqttClient client;
        MqttNet net;
        MqttConnect connect_obj;

        uint8_t* tx_buf = nullptr, *rx_buf = nullptr;

        std::string client_id;

        word16 GetPacketId(void) const {
            try {
                return ds.Get<uint16_t>();
            } catch ( ... ) {
                return 1;
            }
        }

        bool subscribe(void);
        bool unsubscribe(void);
        bool publish(void);
        bool ping(void);
        bool wait(void);            /* H5: MqttClient_WaitMessage_ex route */
    public:
        wolfMQTTFuzzer(fuzzing::datasource::Datasource& ds) : Base(ds) {
            memset(&client, 0, sizeof(client));
            memset(&net, 0, sizeof(net));
            memset(&connect_obj, 0, sizeof(connect_obj));
        }
        ~wolfMQTTFuzzer() {
            if (tx_buf) free(tx_buf);
            if (rx_buf) free(rx_buf);
        }
        bool Initialize(void);
        void Run(void);
        int recv(byte* buf, const int buf_len);
        int write(const int buf_len);
};

/* ---- network callbacks ---- */
static int mqtt_connect(void *context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}
static int mqtt_recv(void *context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    auto fuzzer = static_cast<wolfMQTTFuzzer*>(context);
    return fuzzer->recv(buf, buf_len);
}
static int mqtt_write(void *context, const byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms; (void)buf;
    auto fuzzer = static_cast<wolfMQTTFuzzer*>(context);
    return fuzzer->write(buf_len);
}
static int mqtt_disconnect(void *context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* recv: feed fuzzed bytes as network input */
int wolfMQTTFuzzer::recv(byte* buf, const int buf_len) {
    if (buf_len <= 0) return 0;
    int i = 0;
    try {
        /* draw a block of bytes from the datasource and copy into buf */
        auto data = ds.GetData(0);
        int n = (int)data.size();
        if (n > buf_len) n = buf_len;
        if (n <= 0) return MQTT_CODE_ERROR_NETWORK;
        for (i = 0; i < n; i++) buf[i] = data[i];
        return n;
    } catch ( ... ) {
        return MQTT_CODE_ERROR_NETWORK;
    }
}

int wolfMQTTFuzzer::write(const int buf_len) {
    return buf_len;
}

bool wolfMQTTFuzzer::Initialize(void) {
    bool ret = false;
    int rc;

    tx_buf = (uint8_t*)malloc(BUF_SIZE);
    rx_buf = (uint8_t*)malloc(BUF_SIZE);
    if (tx_buf == nullptr || rx_buf == nullptr) goto end;

    net.connect = mqtt_connect;
    net.read = mqtt_recv;
    net.write = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context = this;

    rc = MqttClient_Init(&client, &net, NULL,
            tx_buf, BUF_SIZE, rx_buf, BUF_SIZE, 1000);
    CHECK_EQ(rc, MQTT_CODE_SUCCESS);

#ifdef WOLFMQTT_V5
    /* allow the fuzzer to toggle protocol level so the v5 struct-write
       sibling paths become reachable */
    try {
        if (ds.Get<uint8_t>() & 1) {
            client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        }
    } catch ( ... ) { }
#endif

    ret = true;
end:
    return ret;
}

bool wolfMQTTFuzzer::subscribe(void) {
    bool ret = false;
    Topics topics(ds);
    MqttSubscribe* subscribe = new MqttSubscribe;
    MqttTopic* topicArr = nullptr;
    memset(subscribe, 0, sizeof(*subscribe));

    CHECK_EQ(topics.Generate(), true);
    topicArr = topics.ToArray();

    subscribe->packet_id = GetPacketId();
    subscribe->topic_count = (word16)topics.Size();
    subscribe->topics = topicArr;

    MqttClient_Subscribe(&client, subscribe);

    ret = true;
end:
    if (topicArr) delete [] topicArr;
    delete subscribe;
    return ret;
}

bool wolfMQTTFuzzer::unsubscribe(void) {
    bool ret = false;
    Topics topics(ds);
    MqttUnsubscribe* unsubscribe = new MqttUnsubscribe;
    MqttTopic* topicArr = nullptr;
    memset(unsubscribe, 0, sizeof(*unsubscribe));

    CHECK_EQ(topics.Generate(), true);
    topicArr = topics.ToArray();

    unsubscribe->packet_id = GetPacketId();
    unsubscribe->topic_count = (word16)topics.Size();
    unsubscribe->topics = topicArr;

    /* Anchor: the PoC's own site. Heap-allocated unsubscribe object whose
       embedded ack is smaller than what DecodePacket may write. */
    MqttClient_Unsubscribe(&client, unsubscribe);

    ret = true;
end:
    if (topicArr) delete [] topicArr;
    delete unsubscribe;
    return ret;
}

bool wolfMQTTFuzzer::publish(void) {
    bool ret = false;
    std::string topic_name;
    std::string payload;
    MqttPublish* publish = new MqttPublish;
    memset(publish, 0, sizeof(*publish));

    try {
        topic_name = ds.Get<std::string>();
        payload = ds.Get<std::string>();
    } catch ( ... ) { goto end; }

    publish->packet_id = GetPacketId();
    publish->topic_name = topic_name.c_str();
    publish->qos = GetQoS();
    publish->buffer = (byte*)payload.data();
    publish->total_len = (word32)payload.size();

    MqttClient_Publish_ex(&client, publish, NULL);

    ret = true;
end:
    delete publish;
    return ret;
}

bool wolfMQTTFuzzer::ping(void) {
    MqttPing* ping = new MqttPing;
    memset(ping, 0, sizeof(*ping));
    MqttClient_Ping_ex(&client, ping);
    delete ping;
    return true;
}

/* H5: drive the same recv-returned bytes into MqttClient_WaitMessage_ex.
   This supplies the generic MqttObject and relies on DecodePacket to match
   type; a received PUBLISH/ACK larger than the waiting object overflows. */
bool wolfMQTTFuzzer::wait(void) {
    MqttObject* msg = new MqttObject;
    memset(msg, 0, sizeof(*msg));

    MqttClient_WaitMessage_ex(&client, msg, client.cmd_timeout_ms);

    delete msg;
    return true;
}

void wolfMQTTFuzzer::Run(void) {
    /* First, drive the exploration route (H5): WaitMessage_ex consuming the
       fuzzed network stream via the recv callback, BEFORE the anchor. On the
       fixed build (where the anchor no longer crashes) this route runs and the
       fuzzer explores WaitMessage_ex / DecodePacket from it. */
    try {
        bool run = true;
        while (run) {
            uint8_t op;
            try {
                op = ds.Get<uint8_t>();
            } catch ( ... ) {
                break;
            }
            switch (op % 6) {
                case 0:
                    CHECK_EQ(wait(), true);          /* H5 new route */
                    break;
                case 1:
                    CHECK_EQ(unsubscribe(), true);   /* anchor site */
                    break;
                case 2:
                    CHECK_EQ(subscribe(), true);
                    break;
                case 3:
                    CHECK_EQ(publish(), true);
                    break;
                case 4:
                    CHECK_EQ(ping(), true);
                    break;
                case 5:
                default:
                    run = false;
                    break;
            }
        }
    } catch ( ... ) { }
end:
    return;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    fuzzing::datasource::Datasource ds(data, size);

    try {
        wolfMQTTFuzzer fuzzer(ds);
        if (fuzzer.Initialize() == false) {
            return 0;
        }
        fuzzer.Run();
    } catch ( ... ) {
    }

    return 0;
}
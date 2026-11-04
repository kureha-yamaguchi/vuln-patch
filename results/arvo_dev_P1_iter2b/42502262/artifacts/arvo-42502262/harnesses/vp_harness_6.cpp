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

/* ---- Base helpers, mirroring reference harness byte->API mapping ---- */

class Base {
    protected:
        fuzzing::datasource::Datasource& ds;
        MqttQoS GetQoS(void) const;
    public:
        Base(fuzzing::datasource::Datasource& ds);
        ~Base();
};

Base::Base(fuzzing::datasource::Datasource& ds) : ds(ds) { }
Base::~Base() { }

MqttQoS Base::GetQoS(void) const {
    switch ( ds.Get<uint8_t>() % 3 ) {
        case 0: return MQTT_QOS_0;
        case 1: return MQTT_QOS_1;
        case 2: return MQTT_QOS_2;
        default: abort();
    }
}

class Topic : public Base {
    private:
        MqttTopic* topic;
        std::vector<std::string> strings;
    public:
        Topic(fuzzing::datasource::Datasource& ds);
        ~Topic();
        bool Generate(void);
        MqttTopic Get(void);
};

Topic::Topic(fuzzing::datasource::Datasource& ds) : Base(ds) {
    topic = new MqttTopic;
}
Topic::~Topic() { delete topic; }

bool Topic::Generate(void) {
    bool ret = false;
    memset(topic, 0, sizeof(*topic));
    strings.push_back( ds.Get<std::string>() );
    topic->topic_filter = strings.back().c_str();
    topic->qos = GetQoS();
    ret = true;
    return ret;
}

MqttTopic Topic::Get(void) { return *topic; }

class Topics : public Base {
    private:
        std::vector<Topic*> topics;
    public:
        Topics(fuzzing::datasource::Datasource& ds);
        ~Topics();
        bool Generate(void);
        MqttTopic* ToArray(void);
        size_t Size(void) const;
};

Topics::Topics(fuzzing::datasource::Datasource& ds) : Base(ds) { }
Topics::~Topics() {
    for (auto& t : topics) delete t;
}

bool Topics::Generate(void) {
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

MqttTopic* Topics::ToArray(void) {
    auto ret = new MqttTopic[topics.size() ? topics.size() : 1];
    for (size_t i = 0; i < Size(); i++) {
        ret[i] = topics[i]->Get();
    }
    return ret;
}

size_t Topics::Size(void) const { return topics.size(); }

/* ---- Fuzzer driver ---- */

class wolfMQTTFuzzer : public Base {
        MqttClient* client;
        MqttNet* net;

        uint8_t* tx_buf = nullptr, *rx_buf = nullptr;
        size_t tx_size = 0, rx_size = 0;

        std::string client_id;

        void* malloc(const size_t n) { return ::malloc(n); }
        void free(void* ptr) { ::free(ptr); }

        word16 GetPacketId(void) const;

    public:
        wolfMQTTFuzzer(fuzzing::datasource::Datasource& ds);
        ~wolfMQTTFuzzer();
        bool Initialize(void);
        void Run(void);
        int recv(byte* buf, const int buf_len);
        int write(const int buf_len);

        bool unsubscribe(void);
};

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

wolfMQTTFuzzer::wolfMQTTFuzzer(fuzzing::datasource::Datasource& ds) :
    Base(ds), client(nullptr), net(nullptr) { }

wolfMQTTFuzzer::~wolfMQTTFuzzer() {
    if (client) {
        MqttClient_DeInit(client);
        delete client;
    }
    if (net) delete net;
    if (tx_buf) free(tx_buf);
    if (rx_buf) free(rx_buf);
}

word16 wolfMQTTFuzzer::GetPacketId(void) const {
    try {
        return ds.Get<word16>();
    } catch ( ... ) {
        return 0;
    }
}

int wolfMQTTFuzzer::recv(byte* buf, const int buf_len) {
    /* Feed fuzz input bytes into the MQTT packet reader, exactly as the
     * reference harness does: pull a chunk of bytes from the datasource. */
    if (buf_len <= 0) return MQTT_CODE_ERROR_NETWORK;
    try {
        const auto data = ds.GetData(0, 1, (size_t)buf_len);
        if (data.size() == 0) {
            return MQTT_CODE_ERROR_NETWORK;
        }
        const int len = (int)(data.size() > (size_t)buf_len ? (size_t)buf_len : data.size());
        memcpy(buf, data.data(), len);
        return len;
    } catch ( ... ) {
        return MQTT_CODE_ERROR_NETWORK;
    }
}

int wolfMQTTFuzzer::write(const int buf_len) {
    return buf_len;
}

bool wolfMQTTFuzzer::Initialize(void) {
    bool ret = false;

    client = new MqttClient;
    net = new MqttNet;
    memset(client, 0, sizeof(*client));
    memset(net, 0, sizeof(*net));

    tx_size = 1024;
    rx_size = 1024;
    tx_buf = (uint8_t*)malloc(tx_size);
    rx_buf = (uint8_t*)malloc(rx_size);
    if (!tx_buf || !rx_buf) return false;

    net->connect = mqtt_connect;
    net->read = mqtt_recv;
    net->write = mqtt_write;
    net->disconnect = mqtt_disconnect;
    net->context = this;

    CHECK_EQ(MqttClient_Init(client, net, NULL,
        tx_buf, (int)tx_size, rx_buf, (int)rx_size, 1000), MQTT_CODE_SUCCESS);

    ret = true;
end:
    return ret;
}

/* The anchored route: drive the PoC into MqttClient_Unsubscribe ->
 * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket.
 * The unsubscribe->ack buffer (packet_obj) is what the overflow writes to. */
bool wolfMQTTFuzzer::unsubscribe(void) {
    bool ret = false;
    MqttUnsubscribe unsubscribe;
    Topics topics(ds);
    MqttTopic* topicArray = nullptr;

    memset(&unsubscribe, 0, sizeof(unsubscribe));

    CHECK_EQ(topics.Generate(), true);

    unsubscribe.packet_id = GetPacketId();
    unsubscribe.topic_count = (word16)topics.Size();
    topicArray = topics.ToArray();
    unsubscribe.topics = topicArray;

    /* This is the call that reaches the crash region via the decode path. */
    MqttClient_Unsubscribe(client, &unsubscribe);

    ret = true;
end:
    if (topicArray) delete[] topicArray;
    return ret;
}

void wolfMQTTFuzzer::Run(void) {
    /* Explore: pick an order of operations from the datasource, but ensure
     * the unsubscribe route (the anchored crash path) is reached. We also
     * add a sibling route via MqttClient_WaitMessage_ex which drives the same
     * decode machinery through a different public entry point. */
    int iterations = 0;
    try {
        iterations = ds.Get<uint8_t>() % 8;
    } catch ( ... ) {
        iterations = 0;
    }

    /* Anchor first: the unsubscribe path reproduces the known decode region. */
    unsubscribe();

    for (int i = 0; i < iterations; i++) {
        uint8_t choice = 0;
        try {
            choice = ds.Get<uint8_t>() % 2;
        } catch ( ... ) {
            break;
        }

        if (choice == 0) {
            /* Sibling route: WaitMessage_ex drives DecodePacket/HandlePacket
             * for an arbitrary received packet type, a path the reference
             * harness's generic driver does not force into the unsubscribe
             * ack object. */
            MqttObject msg;
            memset(&msg, 0, sizeof(msg));
            MqttClient_WaitMessage_ex(client, &msg, 100);
        } else {
            /* Re-entrant unsubscribe to exercise state re-use. */
            unsubscribe();
        }
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;

    fuzzing::datasource::Datasource ds(data, size);

    try {
        wolfMQTTFuzzer fuzzer(ds);
        if (fuzzer.Initialize()) {
            fuzzer.Run();
        }
    } catch ( ... ) {
        /* datasource exhaustion etc. */
    }

    return 0;
}
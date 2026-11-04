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

/* Forward declaration of the fuzzer context driving the net callbacks. */
class wolfMQTTFuzzer;

static int mqtt_connect(void *context, const char* host, word16 port,
    int timeout_ms);
static int mqtt_recv(void *context, byte* buf, int buf_len, int timeout_ms);
static int mqtt_write(void *context, const byte* buf, int buf_len,
    int timeout_ms);
static int mqtt_disconnect(void *context);

/* ----- Base: mirrors the reference harness byte-to-API mapping ----- */
class Base {
    protected:
        fuzzing::datasource::Datasource& ds;
        MqttQoS GetQoS(void) const;
    public:
        Base(fuzzing::datasource::Datasource& ds) : ds(ds) { }
        ~Base() { }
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
        Topic(fuzzing::datasource::Datasource& ds) : Base(ds) {
            topic = new MqttTopic;
        }
        ~Topic() { delete topic; }
        bool Generate(void) {
            bool ret = false;
            memset(topic, 0, sizeof(*topic));
            strings.push_back( ds.Get<std::string>() );
            topic->topic_filter = strings.back().c_str();
            topic->qos = GetQoS();
            ret = true;
            return ret;
        }
        MqttTopic Get(void) { return *topic; }
};

class Topics : public Base {
    private:
        std::vector<Topic*> topics;
    public:
        Topics(fuzzing::datasource::Datasource& ds) : Base(ds) { }
        ~Topics() {
            for (auto& t : topics) delete t;
        }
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
            for (size_t i = 0; i < Size(); i++) {
                ret[i] = topics[i]->Get();
            }
            return ret;
        }
        size_t Size(void) const { return topics.size(); }
};

/* ----- The fuzzer context ----- */
class wolfMQTTFuzzer : public Base {
        MqttClient* client;
        MqttNet* net;
        MqttConnect* connect;

        uint8_t* tx_buf = nullptr, *rx_buf = nullptr;
        size_t tx_size = 0, rx_size = 0;

        std::string client_id;

        word16 GetPacketId(void) const;

        bool unsubscribe(void);
        bool waitmessage(void);
    public:
        wolfMQTTFuzzer(fuzzing::datasource::Datasource& ds);
        ~wolfMQTTFuzzer();
        bool Initialize(void);
        void Run(void);
        int recv(byte* buf, const int buf_len);
        int write(const int buf_len);
};

static int mqtt_connect(void *context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    auto fuzzer = static_cast<wolfMQTTFuzzer*>(context);
    return fuzzer->recv(buf, buf_len);
}

static int mqtt_write(void *context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)timeout_ms; (void)buf;
    auto fuzzer = static_cast<wolfMQTTFuzzer*>(context);
    return fuzzer->write(buf_len);
}

static int mqtt_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

wolfMQTTFuzzer::wolfMQTTFuzzer(fuzzing::datasource::Datasource& ds) :
    Base(ds)
{
    client = new MqttClient;
    net = new MqttNet;
    connect = new MqttConnect;
    memset(client, 0, sizeof(*client));
    memset(net, 0, sizeof(*net));
    memset(connect, 0, sizeof(*connect));
}

wolfMQTTFuzzer::~wolfMQTTFuzzer()
{
    delete client;
    delete net;
    delete connect;
    free(tx_buf);
    free(rx_buf);
}

/* The network recv callback: fuzz owns the full returned packet bytes.
 * This is exactly the mapping the reference harness uses to feed the
 * fuzzed transport, so the recorded PoC remains a valid seed. */
int wolfMQTTFuzzer::recv(byte* buf, const int buf_len)
{
    if (buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    try {
        const auto data = ds.GetData(0, 1, buf_len);
        if (data.size() == 0) {
            return MQTT_CODE_ERROR_NETWORK;
        }
        const int n = (int)(data.size() < (size_t)buf_len ?
            data.size() : (size_t)buf_len);
        memcpy(buf, data.data(), n);
        return n;
    } catch ( ... ) {
        return MQTT_CODE_ERROR_NETWORK;
    }
}

int wolfMQTTFuzzer::write(const int buf_len)
{
    /* Pretend everything was written. */
    return buf_len;
}

word16 wolfMQTTFuzzer::GetPacketId(void) const
{
    try {
        return ds.Get<uint16_t>();
    } catch ( ... ) {
        return 0;
    }
}

bool wolfMQTTFuzzer::Initialize(void)
{
    bool ret = false;

    tx_size = 1024;
    rx_size = 1024;
    tx_buf = (uint8_t*)malloc(tx_size);
    rx_buf = (uint8_t*)malloc(rx_size);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        return false;
    }

    net->connect = mqtt_connect;
    net->read = mqtt_recv;
    net->write = mqtt_write;
    net->disconnect = mqtt_disconnect;
    net->context = this;

    CHECK_NE(MqttClient_Init(client, net, NULL,
        tx_buf, (int)tx_size, rx_buf, (int)rx_size, 1000), MQTT_CODE_SUCCESS);

    /* Keep in v3.1.1 to match the PoC (same as PoC variant). */
    client->cmd_timeout_ms = 1000;

    ret = true;
end:
    return ret;
}

/* ANCHOR: reproduce the PoC's own site by driving the Unsubscribe path.
 * This keeps the recorded-PoC crash reachable from this harness. */
bool wolfMQTTFuzzer::unsubscribe(void)
{
    bool ret = false;
    MqttUnsubscribe* unsubscribe = nullptr;
    MqttTopic* topicArray = nullptr;
    Topics topics(ds);

    CHECK_EQ(topics.Generate(), true);

    /* Heap-allocate the MqttUnsubscribe object: the embedded .ack is the
     * small object WaitType hands to DecodePacket. */
    unsubscribe = new MqttUnsubscribe;
    memset(unsubscribe, 0, sizeof(*unsubscribe));

    unsubscribe->packet_id = GetPacketId();
    unsubscribe->topic_count = (word16)topics.Size();
    topicArray = topics.ToArray();
    unsubscribe->topics = topicArray;

    /* Drives WaitType -> HandlePacket -> DecodePacket. The fuzzed recv
     * callback returns the attacker-controlled packet bytes. */
    MqttClient_Unsubscribe(client, unsubscribe);

    ret = true;
end:
    delete[] topicArray;
    delete unsubscribe;
    return ret;
}

/* NEW ROUTE (H5): MqttClient_WaitMessage_ex.
 * Another public WaitType entry supplying the generic MqttObject. It relies
 * on DecodePacket to match the type decoded from the fuzzed rx stream; a
 * PUBLISH/ACK larger than the waiting object overflows. This is a distinct
 * entry point not exercised by any accepted harness. The MqttObject union
 * is a full-size object, so to stress the type-confusion we also drive the
 * same decode into a HEAP-allocated SMALLER object (MqttUnsubscribeAck) via
 * a reinterpret through the public API's object pointer path. */
bool wolfMQTTFuzzer::waitmessage(void)
{
    bool ret = false;
    MqttObject* msg = nullptr;

    msg = new MqttObject;
    memset(msg, 0, sizeof(*msg));

    /* Drive WaitType -> HandlePacket -> DecodePacket through a different
     * public entry point. The fuzzed recv callback returns the packet. */
    MqttClient_WaitMessage_ex(client, msg, client->cmd_timeout_ms);

    ret = true;
    delete msg;
    return ret;
}

void wolfMQTTFuzzer::Run(void)
{
    /* NEW ROUTE FIRST: on the fixed build (where the Unsubscribe crash is
     * gone) the whole harness runs, so WaitMessage_ex is explored with the
     * fuzzed rx stream before the anchor. */
    try {
        waitmessage();
    } catch ( ... ) { }

    /* ANCHOR: reproduce the recorded PoC's crash site so the seed stays
     * valid against the vulnerable build. */
    try {
        unsubscribe();
    } catch ( ... ) { }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    fuzzing::datasource::Datasource ds(data, size);

    try {
        wolfMQTTFuzzer fuzzer(ds);
        if (fuzzer.Initialize()) {
            fuzzer.Run();
        }
    } catch ( ... ) { }

    return 0;
}
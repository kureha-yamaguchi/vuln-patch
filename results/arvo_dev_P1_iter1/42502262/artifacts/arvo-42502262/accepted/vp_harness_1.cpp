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

#define BADPTR ((void*)0x12)
#define MAX_TOPICS 50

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
        default: return MQTT_QOS_2;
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
            memset(topic, 0, sizeof(*topic));
            strings.push_back( ds.Get<std::string>() );
            topic->topic_filter = strings.back().c_str();
            topic->qos = GetQoS();
            return true;
        }
        MqttTopic Get(void) { return *topic; }
};

class Topics : public Base {
    private:
        std::vector<Topic*> topics;
    public:
        Topics(fuzzing::datasource::Datasource& ds) : Base(ds) { }
        ~Topics() { for (auto& t : topics) delete t; }
        bool Generate(void) {
            bool ret = false;
            try {
                const auto numTopics = ds.Get<uint16_t>() % (MAX_TOPICS+1);
                for (size_t i = 0; i < numTopics; i++) {
                    topics.push_back(new Topic(ds));
                    if ( topics.back()->Generate() != true ) return false;
                }
                ret = true;
            } catch ( ... ) { }
            return ret;
        }
        MqttTopic* ToArray(void) {
            auto ret = new MqttTopic[topics.size() ? topics.size() : 1];
            for (size_t i = 0; i < topics.size(); i++) ret[i] = topics[i]->Get();
            return ret;
        }
        size_t Size(void) const { return topics.size(); }
};

class wolfMQTTFuzzer : public Base {
        MqttClient* client;
        MqttNet* net;
        MqttConnect* connect;

        uint8_t* tx_buf = nullptr, *rx_buf = nullptr;
        size_t tx_size = 0, rx_size = 0;

        std::string client_id;
        std::string lwt_topic;
        std::vector<uint8_t> lwt_payload;
        MqttMessage* lwt_msg = nullptr;

        void* malloc(const size_t n) { return n == 0 ? BADPTR : ::malloc(n); }
        void free(void* ptr) { if ( ptr == BADPTR || ptr == nullptr ) return; ::free(ptr); }

        word16 GetPacketId(void) const { return ds.Get<word16>(); }

        bool subscribe(void);
        bool unsubscribe(void);
        bool publish(void);
        bool ping(void);
        bool wait(void);
        /* sibling explorations */
        bool waitMessage(void);
        bool reconnect(void);
        bool auth(void);
    public:
        wolfMQTTFuzzer(fuzzing::datasource::Datasource& ds);
        ~wolfMQTTFuzzer();
        bool Initialize(void);
        void Run(void);
        int recv(byte* buf, const int buf_len);
        int write(const int buf_len);
};

static int mqtt_connect(void *context, const char* host, word16 port, int timeout_ms)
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

static int mqtt_write(void *context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    (void)buf;
    auto fuzzer = static_cast<wolfMQTTFuzzer*>(context);
    return fuzzer->write(buf_len);
}

static int mqtt_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

int wolfMQTTFuzzer::recv(byte* buf, const int buf_len) {
    try {
        const auto data = ds.GetData(0);
        const size_t copySize = (size_t)buf_len > data.size() ? data.size() : (size_t)buf_len;
        if ( copySize == 0 ) {
            return MQTT_CODE_ERROR_NETWORK;
        }
        memcpy(buf, data.data(), copySize);
        return (int)copySize;
    } catch ( ... ) {
        return MQTT_CODE_ERROR_NETWORK;
    }
}

int wolfMQTTFuzzer::write(const int buf_len) {
    return buf_len;
}

/* Exact-size heap allocations so that any decode of a mismatched/oversized
 * packet object into the caller's struct is caught by ASAN. */
bool wolfMQTTFuzzer::subscribe(void) {
    MqttSubscribe* subscribe = nullptr;
    MqttTopic* topicsArray = nullptr;
    bool ret = false;

    try {
        subscribe = (MqttSubscribe*)this->malloc(sizeof(MqttSubscribe));
        memset(subscribe, 0, sizeof(*subscribe));

        Topics topics(ds);
        if ( topics.Generate() == true ) {
            subscribe->packet_id = GetPacketId();
            topicsArray = topics.ToArray();
            subscribe->topic_count = (int)topics.Size();
            subscribe->topics = topicsArray;

            if ( MqttClient_Subscribe(client, subscribe) == MQTT_CODE_SUCCESS ) {
                ret = true;
            }
        }
    } catch ( ... ) { }

    this->free(subscribe);
    delete[] topicsArray;
    return ret;
}

bool wolfMQTTFuzzer::unsubscribe(void) {
    MqttUnsubscribe* unsubscribe = nullptr;
    MqttTopic* topicsArray = nullptr;
    bool ret = false;

    try {
        unsubscribe = (MqttUnsubscribe*)this->malloc(sizeof(MqttUnsubscribe));
        memset(unsubscribe, 0, sizeof(*unsubscribe));

        Topics topics(ds);
        if ( topics.Generate() == true ) {
            unsubscribe->packet_id = GetPacketId();
            topicsArray = topics.ToArray();
            unsubscribe->topic_count = (int)topics.Size();
            unsubscribe->topics = topicsArray;

            if ( MqttClient_Unsubscribe(client, unsubscribe) == MQTT_CODE_SUCCESS ) {
                ret = true;
            }
        }
    } catch ( ... ) { }

    this->free(unsubscribe);
    delete[] topicsArray;
    return ret;
}

bool wolfMQTTFuzzer::publish(void) {
    MqttPublish* publish = nullptr;
    bool ret = false;

    try {
        publish = (MqttPublish*)this->malloc(sizeof(MqttPublish));
        memset(publish, 0, sizeof(*publish));

        publish->retain = ds.Get<bool>() ? 1 : 0;
        publish->qos = GetQoS();
        publish->duplicate = ds.Get<bool>() ? 1 : 0;

        const auto topic_name = ds.Get<std::string>();
        publish->topic_name = topic_name.c_str();

        publish->packet_id = GetPacketId();

        auto buffer = ds.GetData(0);
        publish->buffer = buffer.data();
        publish->total_len = (word32)buffer.size();

        if ( MqttClient_Publish(client, publish) == MQTT_CODE_SUCCESS ) {
            ret = true;
        }
    } catch ( ... ) { }

    this->free(publish);
    return ret;
}

bool wolfMQTTFuzzer::ping(void) {
    MqttPing* ping = nullptr;
    bool ret = false;

    try {
        ping = (MqttPing*)this->malloc(sizeof(MqttPing));
        memset(ping, 0, sizeof(*ping));
        if ( MqttClient_Ping_ex(client, ping) == MQTT_CODE_SUCCESS ) {
            ret = true;
        }
    } catch ( ... ) { }

    this->free(ping);
    return ret;
}

bool wolfMQTTFuzzer::wait(void) {
    /* Same as reference: bypass */
    return true;
}

bool wolfMQTTFuzzer::waitMessage(void) {
    try {
        return MqttClient_WaitMessage(client, 1000) == MQTT_CODE_SUCCESS;
    } catch ( ... ) { }
    return false;
}

bool wolfMQTTFuzzer::reconnect(void) {
    MqttConnect* c = nullptr;
    bool ret = false;
    std::string cid;

    try {
        c = (MqttConnect*)this->malloc(sizeof(MqttConnect));
        memset(c, 0, sizeof(*c));
        c->keep_alive_sec = ds.Get<word16>();
        c->clean_session = ds.Get<bool>() ? 1 : 0;
        cid = ds.Get<std::string>();
        c->client_id = cid.c_str();
        c->enable_lwt = 0;
        if ( MqttClient_Connect(client, c) == MQTT_CODE_SUCCESS ) {
            ret = true;
        }
#ifdef WOLFMQTT_V5
        if ( c->ack.props != NULL ) {
            MqttClient_PropsFree(c->ack.props);
            c->ack.props = NULL;
        }
#endif
    } catch ( ... ) { }

    this->free(c);
    return ret;
}

bool wolfMQTTFuzzer::auth(void) {
#ifdef WOLFMQTT_V5
    MqttAuth* a = nullptr;
    bool ret = false;
    try {
        a = (MqttAuth*)this->malloc(sizeof(MqttAuth));
        memset(a, 0, sizeof(*a));
        a->reason_code = ds.Get<uint8_t>();
        if ( MqttClient_Auth(client, a) == MQTT_CODE_SUCCESS ) {
            ret = true;
        }
        if ( a->props != NULL ) {
            MqttClient_PropsFree(a->props);
            a->props = NULL;
        }
    } catch ( ... ) { }
    this->free(a);
    return ret;
#else
    return true;
#endif
}

wolfMQTTFuzzer::wolfMQTTFuzzer(fuzzing::datasource::Datasource& ds) :
    Base(ds) {
    client = (MqttClient*)this->malloc(sizeof(*client));
    memset(client, 0, sizeof(*client));
    net = (MqttNet*)this->malloc(sizeof(*net));
    memset(net, 0, sizeof(*net));
    connect = (MqttConnect*)this->malloc(sizeof(*connect));
    memset(connect, 0, sizeof(*connect));
}

wolfMQTTFuzzer::~wolfMQTTFuzzer() {
#ifdef WOLFMQTT_V5
    if ( connect->ack.props != NULL ) {
        MqttClient_PropsFree(connect->ack.props);
        connect->ack.props = NULL;
    }
#endif
    this->free(tx_buf);
    this->free(rx_buf);
    this->free(client);
    this->free(net);
    this->free(connect);
    this->free(lwt_msg);
}

bool wolfMQTTFuzzer::Initialize(void) {
    bool ret = false;

    try {
        memset(net, 0, sizeof(*net));
        net->connect = mqtt_connect;
        net->read = mqtt_recv;
        net->write = mqtt_write;
        net->disconnect = mqtt_disconnect;
        net->context = this;

        tx_size = ds.Get<uint16_t>();
        tx_buf = (uint8_t*)this->malloc(tx_size);
        rx_size = ds.Get<uint16_t>();
        rx_buf = (uint8_t*)this->malloc(rx_size);

        if ( MqttClient_Init(client, net, NULL, tx_buf, (int)tx_size,
                    rx_buf, (int)rx_size, 1000) != MQTT_CODE_SUCCESS ) {
            return false;
        }

        if ( MqttClient_NetConnect(client, "dummy", 0, 1000, 0, NULL) != MQTT_CODE_SUCCESS ) {
            return false;
        }

        memset(connect, 0, sizeof(*connect));
        connect->keep_alive_sec = ds.Get<word16>();
        connect->clean_session = ds.Get<bool>() ? 1 : 0;
        client_id = ds.Get<std::string>();
        connect->client_id = client_id.c_str();
        connect->enable_lwt = ds.Get<bool>() ? 1 : 0;

        if ( connect->enable_lwt ) {
            lwt_msg = (MqttMessage*)this->malloc(sizeof(MqttMessage));
            memset(lwt_msg, 0, sizeof(*lwt_msg));
            lwt_msg->qos = GetQoS();
            lwt_msg->retain = ds.Get<bool>() ? 1 : 0;
            lwt_topic = ds.Get<std::string>();
            lwt_msg->topic_name = lwt_topic.c_str();
            lwt_payload = ds.GetData(0);
            lwt_msg->buffer = lwt_payload.data();
            lwt_msg->total_len = (word32)lwt_payload.size();
            connect->lwt_msg = lwt_msg;
        }

        if ( MqttClient_Connect(client, connect) != MQTT_CODE_SUCCESS ) {
            return false;
        }

        ret = true;
    } catch ( ... ) { }

    return ret;
}

void wolfMQTTFuzzer::Run(void) {
    try {
        const auto numActions = ds.Get<uint8_t>() % 20;
        for (size_t i = 0; i < numActions; i++) {
            switch ( ds.Get<uint8_t>() ) {
                case 0: subscribe(); break;
                case 1: unsubscribe(); break;
                case 2: publish(); break;
                case 3: ping(); break;
                case 4: wait(); break;
                /* Sibling paths into WaitType/HandlePacket/DecodePacket
                 * with different packet_obj types. */
                case 5: waitMessage(); break;
                case 6: reconnect(); break;
                case 7: auth(); break;
                case 8: unsubscribe(); unsubscribe(); break;
                case 9: subscribe(); unsubscribe(); break;
                default: break;
            }
        }
    } catch ( ... ) { }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    fuzzing::datasource::Datasource ds(data, size);
    {
        wolfMQTTFuzzer fuzzer(ds);
        if ( fuzzer.Initialize() == true ) {
            fuzzer.Run();
        }
    }
    return 0;
}
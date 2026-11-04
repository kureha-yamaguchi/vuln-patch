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

/*
 * Root-cause probe for the MqttDecode_Vbi over-read reached via
 * MqttDecode_Props <- MqttDecode_Disconnect <- MqttClient_WaitMessage.
 *
 * Anchor: the same Datasource-driven client as the reference harness
 * (rx bytes come from ds.GetData() in the net read callback).
 * Explore: every packet the client reads is copied into an exactly-sized
 * heap buffer and re-decoded through the sibling property decoders
 * (Disconnect, Auth, ConnectAck, PublishResp), so ASan sees any read
 * past the real end of the received packet.
 */

static int mqtt_message_cb(MqttClient *client, MqttMessage *msg,
                           byte msg_new, byte msg_done)
{
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

class wolfMQTTFuzzer {
        fuzzing::datasource::Datasource& ds;
        MqttClient* client;
        MqttNet* net;
        MqttConnect* connect;

        uint8_t* tx_buf = nullptr, *rx_buf = nullptr;
        size_t tx_size = 0, rx_size = 0;

        std::string client_id;
        std::vector<std::string> strings;

        void* xmalloc(const size_t n) { return n == 0 ? BADPTR : ::malloc(n); }
        void xfree(void* p) { if (p != nullptr && p != BADPTR) ::free(p); }

        MqttQoS GetQoS(void) {
            switch (ds.Get<uint8_t>() % 3) {
                case 0: return MQTT_QOS_0;
                case 1: return MQTT_QOS_1;
                default: return MQTT_QOS_2;
            }
        }

        bool subscribe(void);
        bool unsubscribe(void);
        bool publish(void);
        bool ping(void);
        bool wait(void);
        void redecode(void);
    public:
        wolfMQTTFuzzer(fuzzing::datasource::Datasource& ds) : ds(ds) {
            client = new MqttClient;
            net = new MqttNet;
            connect = new MqttConnect;
            memset(client, 0, sizeof(*client));
            memset(net, 0, sizeof(*net));
            memset(connect, 0, sizeof(*connect));
        }
        ~wolfMQTTFuzzer() {
            xfree(tx_buf);
            xfree(rx_buf);
            delete client;
            delete net;
            delete connect;
        }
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
        if (buf_len <= 0) return 0;
        const size_t copySize = (size_t)buf_len > data.size() ? data.size() : (size_t)buf_len;
        if (copySize) memcpy(buf, data.data(), copySize);
        return (int)copySize;
    } catch ( ... ) {
        return -1;
    }
}

int wolfMQTTFuzzer::write(const int buf_len) {
    try {
        const auto r = ds.Get<uint32_t>();
        if (buf_len <= 0) return 0;
        return (int)(r % ((uint32_t)buf_len + 1));
    } catch ( ... ) {
        return -1;
    }
}

/* Re-decode the packet the client just read, under several packet types,
 * from an exactly-sized heap copy. */
void wolfMQTTFuzzer::redecode(void) {
#ifdef WOLFMQTT_V5
    int len = client->packet.buf_len;
    if (len <= 0 || client->rx_buf == nullptr) return;
    if (len > client->rx_buf_len) len = client->rx_buf_len;

    const byte types[] = {
        (byte)(MQTT_PACKET_TYPE_DISCONNECT << 4),
        (byte)(MQTT_PACKET_TYPE_AUTH << 4),
        (byte)(MQTT_PACKET_TYPE_CONNECT_ACK << 4),
        (byte)(MQTT_PACKET_TYPE_PUBLISH_ACK << 4),
    };

    for (size_t t = 0; t < sizeof(types); t++) {
        byte* copy = (byte*)::malloc((size_t)len);
        if (!copy) return;
        memcpy(copy, client->rx_buf, (size_t)len);
        copy[0] = types[t];

        switch (t) {
            case 0: {
                MqttDisconnect disc;
                memset(&disc, 0, sizeof(disc));
                (void)MqttDecode_Disconnect(copy, len, &disc);
                if (disc.props) MqttProps_Free(disc.props);
                break;
            }
            case 1: {
                MqttAuth auth;
                memset(&auth, 0, sizeof(auth));
                (void)MqttDecode_Auth(copy, len, &auth);
                if (auth.props) MqttProps_Free(auth.props);
                break;
            }
            case 2: {
                MqttConnectAck ack;
                memset(&ack, 0, sizeof(ack));
                ack.protocol_level = 5;
                (void)MqttDecode_ConnectAck(copy, len, &ack);
                if (ack.props) MqttProps_Free(ack.props);
                break;
            }
            case 3: {
                MqttPublishResp resp;
                memset(&resp, 0, sizeof(resp));
                resp.protocol_level = 5;
                (void)MqttDecode_PublishResp(copy, len,
                        MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);
                if (resp.props) MqttProps_Free(resp.props);
                break;
            }
        }
        ::free(copy);
    }
#endif
}

bool wolfMQTTFuzzer::subscribe(void) {
    bool ret = false;
    MqttTopic* topics = nullptr;
    try {
        MqttSubscribe sub;
        memset(&sub, 0, sizeof(sub));
        sub.packet_id = ds.Get<word16>();
        const size_t n = ds.Get<uint16_t>() % (MAX_TOPICS + 1);
        topics = new MqttTopic[n ? n : 1];
        memset(topics, 0, sizeof(MqttTopic) * (n ? n : 1));
        for (size_t i = 0; i < n; i++) {
            strings.push_back(ds.Get<std::string>());
            topics[i].topic_filter = strings.back().c_str();
            topics[i].qos = GetQoS();
        }
        sub.topic_count = (int)n;
        sub.topics = topics;
        if (MqttClient_Subscribe(client, &sub) == MQTT_CODE_SUCCESS) ret = true;
        redecode();
    } catch ( ... ) { }
    delete[] topics;
    return ret;
}

bool wolfMQTTFuzzer::unsubscribe(void) {
    bool ret = false;
    MqttTopic* topics = nullptr;
    try {
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));
        unsub.packet_id = ds.Get<word16>();
        const size_t n = ds.Get<uint16_t>() % (MAX_TOPICS + 1);
        topics = new MqttTopic[n ? n : 1];
        memset(topics, 0, sizeof(MqttTopic) * (n ? n : 1));
        for (size_t i = 0; i < n; i++) {
            strings.push_back(ds.Get<std::string>());
            topics[i].topic_filter = strings.back().c_str();
            topics[i].qos = GetQoS();
        }
        unsub.topic_count = (int)n;
        unsub.topics = topics;
        if (MqttClient_Unsubscribe(client, &unsub) == MQTT_CODE_SUCCESS) ret = true;
        redecode();
    } catch ( ... ) { }
    delete[] topics;
    return ret;
}

bool wolfMQTTFuzzer::publish(void) {
    bool ret = false;
    try {
        MqttPublish pub;
        memset(&pub, 0, sizeof(pub));
        pub.retain = ds.Get<bool>() ? 1 : 0;
        pub.qos = GetQoS();
        pub.duplicate = ds.Get<bool>() ? 1 : 0;
        strings.push_back(ds.Get<std::string>());
        pub.topic_name = strings.back().c_str();
        pub.packet_id = ds.Get<word16>();
        auto payload = ds.GetData(0);
        std::vector<byte> buf(payload.begin(), payload.end());
        buf.push_back(0);
        pub.buffer = buf.data();
        pub.total_len = (word32)payload.size();
        if (MqttClient_Publish(client, &pub) == MQTT_CODE_SUCCESS) ret = true;
        redecode();
    } catch ( ... ) { }
    return ret;
}

bool wolfMQTTFuzzer::ping(void) {
    bool ret = MqttClient_Ping(client) == MQTT_CODE_SUCCESS;
    redecode();
    return ret;
}

bool wolfMQTTFuzzer::wait(void) {
    bool ret = MqttClient_WaitMessage(client, 1000) == MQTT_CODE_SUCCESS;
    redecode();
    return ret;
}

bool wolfMQTTFuzzer::Initialize(void) {
    bool ret = false;

    try {
        net->connect = mqtt_connect;
        net->read = mqtt_recv;
        net->write = mqtt_write;
        net->disconnect = mqtt_disconnect;
        net->context = this;

        tx_size = ds.Get<uint16_t>();
        tx_buf = (uint8_t*)xmalloc(tx_size);
        rx_size = ds.Get<uint16_t>();
        rx_buf = (uint8_t*)xmalloc(rx_size);

        CHECK_EQ(MqttClient_Init(client, net, mqtt_message_cb,
                    tx_buf, (int)tx_size, rx_buf, (int)rx_size, 1000),
                 MQTT_CODE_SUCCESS);

        connect->keep_alive_sec = ds.Get<word16>();
        connect->clean_session = ds.Get<bool>() ? 1 : 0;
        client_id = ds.Get<std::string>();
        connect->client_id = client_id.c_str();
        connect->enable_lwt = 0;

        CHECK_EQ(MqttClient_NetConnect(client, "dummy", 0, 1000, 0, NULL),
                 MQTT_CODE_SUCCESS);
        {
            const int rc = MqttClient_Connect(client, connect);
            redecode();
            CHECK_EQ(rc, MQTT_CODE_SUCCESS);
        }

        ret = true;
    } catch ( ... ) { }

end:
    return ret;
}

void wolfMQTTFuzzer::Run(void) {
    try {
        const auto numOps = ds.Get<uint8_t>();
        for (size_t i = 0; i < numOps; i++) {
            switch (ds.Get<uint8_t>() % 5) {
                case 0: subscribe(); break;
                case 1: unsubscribe(); break;
                case 2: publish(); break;
                case 3: ping(); break;
                case 4: wait(); break;
            }
        }
    } catch ( ... ) { }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzzing::datasource::Datasource ds(data, size);
    wolfMQTTFuzzer fuzzer(ds);

    CHECK_EQ(fuzzer.Initialize(), true);
    fuzzer.Run();

end:
    return 0;
}
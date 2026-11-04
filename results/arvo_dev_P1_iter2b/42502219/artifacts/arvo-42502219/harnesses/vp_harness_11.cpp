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

#define MAX_TOPICS 50

class Harness;

static int h_connect(void *context, const char* host, word16 port, int timeout_ms);
static int h_recv(void *context, byte* buf, int buf_len, int timeout_ms);
static int h_write(void *context, const byte* buf, int buf_len, int timeout_ms);
static int h_disconnect(void *context);

static int h_message_cb(MqttClient *client, MqttMessage *msg, byte msg_new, byte msg_done)
{
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

class Harness {
    private:
        fuzzing::datasource::Datasource& ds;
        MqttClient* client = nullptr;
        MqttNet* net = nullptr;
        MqttConnect* connect = nullptr;
        uint8_t* tx_buf = nullptr;
        uint8_t* rx_buf = nullptr;
        size_t tx_size = 0, rx_size = 0;
        bool inited = false;
        std::string client_id;

        MqttQoS GetQoS(void) {
            switch (ds.Get<uint8_t>() % 3) {
                case 0: return MQTT_QOS_0;
                case 1: return MQTT_QOS_1;
                default: return MQTT_QOS_2;
            }
        }

        void doConnect(void) {
            memset(connect, 0, sizeof(*connect));
            connect->keep_alive_sec = ds.Get<uint16_t>();
            connect->clean_session = ds.Get<bool>() ? 1 : 0;
            client_id = ds.Get<std::string>();
            connect->client_id = client_id.c_str();
            /* NEW ROUTE: MqttClient_Connect -> WaitType(CONNECT_ACK) -> DecodePacket */
            int rc = MqttClient_Connect(client, connect);
            (void)MqttClient_ReturnCodeToString(rc);
        }

        void subscribe(void) {
            std::vector<std::string> strs;
            std::vector<MqttTopic> topics;
            MqttSubscribe sub;
            memset(&sub, 0, sizeof(sub));
            sub.packet_id = ds.Get<uint16_t>();
            const size_t n = ds.Get<uint16_t>() % (MAX_TOPICS + 1);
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
            int rc = MqttClient_Subscribe(client, &sub);
            (void)MqttClient_ReturnCodeToString(rc);
        }

        void unsubscribe(void) {
            std::vector<std::string> strs;
            std::vector<MqttTopic> topics;
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));
            unsub.packet_id = ds.Get<uint16_t>();
            const size_t n = ds.Get<uint16_t>() % (MAX_TOPICS + 1);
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
            int rc = MqttClient_Unsubscribe(client, &unsub);
            (void)MqttClient_ReturnCodeToString(rc);
        }

        void ping(void) {
            MqttPing p;
            memset(&p, 0, sizeof(p));
            int rc = MqttClient_Ping_ex(client, &p);
            (void)MqttClient_ReturnCodeToString(rc);
        }

        void wait(void) {
            int rc = MqttClient_WaitMessage(client, 1000);
            (void)MqttClient_ReturnCodeToString(rc);
        }

        void auth(void) {
#ifdef WOLFMQTT_V5
            /* NEW ROUTE: MqttClient_Auth -> WaitType(AUTH) -> DecodePacket,
               any incoming DISCONNECT/AUTH with properties lands in Decode_Props */
            MqttAuth a;
            memset(&a, 0, sizeof(a));
            int rc = MqttClient_Auth(client, &a);
            (void)MqttClient_ReturnCodeToString(rc);
#endif
        }

        void disconnect(void) {
            int rc = MqttClient_Disconnect(client);
            (void)MqttClient_ReturnCodeToString(rc);
        }

    public:
        Harness(fuzzing::datasource::Datasource& d) : ds(d) {
            client = new MqttClient;
            net = new MqttNet;
            connect = new MqttConnect;
            memset(client, 0, sizeof(*client));
            memset(net, 0, sizeof(*net));
            memset(connect, 0, sizeof(*connect));
        }

        ~Harness() {
            if (inited) {
                MqttClient_DeInit(client);
            }
            delete[] tx_buf;
            delete[] rx_buf;
            delete connect;
            delete net;
            delete client;
        }

        int recv(byte* buf, const int buf_len) {
            try {
                const auto d = ds.GetData(0);
                size_t copySize = d.size();
                if (buf_len < 0) return -1;
                if (copySize > (size_t)buf_len) copySize = (size_t)buf_len;
                if (copySize) memcpy(buf, d.data(), copySize);

                /* Oracle: VBI round-trip for values within 3-byte encoding */
                if (copySize >= 1) {
                    word32 x = 0;
                    for (size_t i = 0; i < copySize && i < 3; i++) {
                        x |= ((word32)d[i]) << (8 * i);
                    }
                    x &= 0x1FFFFF; /* < 128^3 */
                    byte enc[8];
                    memset(enc, 0, sizeof(enc));
                    int elen = MqttEncode_Vbi(enc, x);
                    if (elen > 0 && elen <= 4) {
                        word32 back = 0xFFFFFFFF;
                        int dlen = MqttDecode_Vbi(enc, &back, (word32)elen);
                        if (dlen != elen || back != x) {
                            fprintf(stderr, "[oracle:vbi-roundtrip] x=%u enc=%d dec=%d back=%u\n",
                                    (unsigned)x, elen, dlen, (unsigned)back);
                            std::abort();
                        }
                    }
                }
                return (int)copySize;
            } catch (...) {
                return -1;
            }
        }

        int write(const int buf_len) {
            return buf_len;
        }

        bool Initialize(void) {
            try {
                net->connect = h_connect;
                net->read = h_recv;
                net->write = h_write;
                net->disconnect = h_disconnect;
                net->context = this;

                tx_size = ds.Get<uint16_t>();
                tx_size = 4096;
                tx_buf = new uint8_t[tx_size];
                rx_size = ds.Get<uint16_t>();
                rx_size = 4096;
                rx_buf = new uint8_t[rx_size];

                if (MqttClient_Init(client, net, h_message_cb,
                            tx_buf, (int)tx_size, rx_buf, (int)rx_size, 1000) != MQTT_CODE_SUCCESS) {
                    return false;
                }
                inited = true;

                (void)MqttClient_NetConnect(client, "localhost", 1883, 1000, 0, NULL);

                doConnect();
            } catch (...) {
                return inited;
            }
            return true;
        }

        void Run(void) {
            try {
                while (true) {
                    switch (ds.Get<uint8_t>()) {
                        case 0: subscribe(); break;
                        case 1: unsubscribe(); break;
                        case 2: ping(); break;
                        case 3: wait(); break;
                        case 4: wait(); break;
                        case 5: auth(); break;
                        case 6: doConnect(); break;
                        case 7: disconnect(); break;
                        default: break;
                    }
                }
            } catch (...) { }
        }
};

static int h_connect(void *context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int h_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    auto h = static_cast<Harness*>(context);
    return h->recv(buf, buf_len);
}

static int h_write(void *context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)buf; (void)timeout_ms;
    auto h = static_cast<Harness*>(context);
    return h->write(buf_len);
}

static int h_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzzing::datasource::Datasource ds(data, size);
    Harness h(ds);
    if (h.Initialize()) {
        h.Run();
    }
    return 0;
}
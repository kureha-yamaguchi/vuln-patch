#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <vector>
#include <string>

#define CHECK_EQ(expr, res) if ( (expr) != (res) ) { goto end; }

#define MAX_TOPICS 50

/* ---- transport buffers / state ---- */
static const size_t kTxSize = 1024;

class Harness;

static int mqtt_connect(void *context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}
static int mqtt_disconnect(void *context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* recv and write dispatch to the harness instance */
static int mqtt_recv(void *context, byte* buf, int buf_len, int timeout_ms);
static int mqtt_write(void *context, const byte* buf, int buf_len, int timeout_ms);

class Harness {
    public:
        fuzzing::datasource::Datasource& ds;

        MqttClient client;
        MqttNet net;

        uint8_t* tx_buf = nullptr;
        uint8_t* rx_buf = nullptr;
        size_t tx_size = 0;
        size_t rx_size = 0;

        /* the stream of bytes handed out through the recv callback */
        std::vector<uint8_t> recvData;
        size_t recvPos = 0;

        Harness(fuzzing::datasource::Datasource& ds) : ds(ds) {
            memset(&client, 0, sizeof(client));
            memset(&net, 0, sizeof(net));
        }

        ~Harness() {
            if (tx_buf) free(tx_buf);
            if (rx_buf) free(rx_buf);
        }

        MqttQoS GetQoS(void) {
            switch ( ds.Get<uint8_t>() % 3 ) {
                case 0: return MQTT_QOS_0;
                case 1: return MQTT_QOS_1;
                default: return MQTT_QOS_2;
            }
        }

        int recv(byte* buf, const int buf_len) {
            if (buf_len <= 0) return 0;
            if (recvPos >= recvData.size()) {
                /* no more bytes -> emulate closed/error so library bails */
                return MQTT_CODE_ERROR_NETWORK;
            }
            int toCopy = buf_len;
            size_t avail = recvData.size() - recvPos;
            if ((size_t)toCopy > avail) toCopy = (int)avail;
            memcpy(buf, &recvData[recvPos], toCopy);
            recvPos += toCopy;
            return toCopy;
        }

        int write(const int buf_len) {
            /* pretend everything was written */
            return buf_len;
        }

        bool Initialize(void) {
            bool ret = false;
            try {
                /* buffer sizes are fuzzer-controlled - this is the key:
                 * rx_buf may be smaller than what MqttPacket_Read reports,
                 * which is the root-cause of the overflow. Give the fuzzer
                 * the whole range. */
                tx_size = kTxSize;
                rx_size = (ds.Get<uint16_t>() % 512) + 2; /* small, attacker-ish */

                tx_buf = (uint8_t*)malloc(tx_size);
                rx_buf = (uint8_t*)malloc(rx_size);
                if (!tx_buf || !rx_buf) goto end;

                memset(&net, 0, sizeof(net));
                net.connect = mqtt_connect;
                net.read = mqtt_recv;
                net.write = mqtt_write;
                net.disconnect = mqtt_disconnect;
                net.context = this;

                if (MqttClient_Init(&client, &net, NULL,
                        tx_buf, (int)tx_size,
                        rx_buf, (int)rx_size,
                        1000) != MQTT_CODE_SUCCESS) {
                    goto end;
                }

            #ifdef WOLFMQTT_V5
                client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            #endif

                ret = true;
            } catch ( ... ) { }
        end:
            return ret;
        }

        /* fill the recv stream from the fuzz data remainder */
        void LoadRecvData(void) {
            try {
                auto v = ds.GetData(0);
                recvData.assign(v.begin(), v.end());
            } catch ( ... ) { }
            recvPos = 0;
        }

        word16 GetPacketId(void) {
            try { return ds.Get<uint16_t>(); } catch ( ... ) { return 0; }
        }

        /* ------- anchor: unsubscribe path (original PoC route) ------- */
        bool unsubscribe(void) {
            MqttUnsubscribe us;
            MqttTopic topic;
            std::string filter;

            memset(&us, 0, sizeof(us));
            memset(&topic, 0, sizeof(topic));

            try {
                filter = ds.Get<std::string>();
            } catch ( ... ) {
                filter = "a";
            }
            topic.topic_filter = filter.c_str();

            us.packet_id = GetPacketId();
            us.topic_count = 1;
            us.topics = &topic;

            (void)MqttClient_Unsubscribe(&client, &us);
            return true;
        }

        /* ------- H2 exploration: PUBLISH / WaitMessage path ------- */
        bool wait_message(void) {
            MqttObject msg;
            memset(&msg, 0, sizeof(msg));
            (void)MqttClient_WaitMessage_ex(&client, &msg, 1000);
            return true;
        }

        /* ------- sibling: subscribe path ------- */
        bool subscribe(void) {
            MqttSubscribe sub;
            MqttTopic topic;
            std::string filter;

            memset(&sub, 0, sizeof(sub));
            memset(&topic, 0, sizeof(topic));

            try {
                filter = ds.Get<std::string>();
            } catch ( ... ) {
                filter = "a";
            }
            topic.topic_filter = filter.c_str();
            try { topic.qos = GetQoS(); } catch ( ... ) { topic.qos = MQTT_QOS_0; }

            sub.packet_id = GetPacketId();
            sub.topic_count = 1;
            sub.topics = &topic;

            (void)MqttClient_Subscribe(&client, &sub);
            return true;
        }

        /* ------- sibling: publish path (drives PUBLISH decode + resp encode) ------- */
        bool publish(void) {
            MqttPublish pub;
            std::string topicName;
            std::string payload;

            memset(&pub, 0, sizeof(pub));

            try {
                topicName = ds.Get<std::string>();
            } catch ( ... ) {
                topicName = "a";
            }
            try {
                payload = ds.Get<std::string>();
            } catch ( ... ) {
                payload = "";
            }

            pub.packet_id = GetPacketId();
            pub.topic_name = topicName.c_str();
            try { pub.qos = GetQoS(); } catch ( ... ) { pub.qos = MQTT_QOS_0; }
            pub.buffer = (byte*)payload.data();
            pub.total_len = (word32)payload.size();

            (void)MqttClient_Publish(&client, &pub);
            return true;
        }

        bool ping(void) {
            MqttPing p;
            memset(&p, 0, sizeof(p));
            (void)MqttClient_Ping_ex(&client, &p);
            return true;
        }

    #ifdef WOLFMQTT_V5
        bool auth(void) {
            MqttAuth a;
            memset(&a, 0, sizeof(a));
            (void)MqttClient_Auth(&client, &a);
            return true;
        }
    #endif

        void Run(void) {
            LoadRecvData();

            /* A loop of fuzzer-chosen operations, so the recv stream (PoC
             * bytes) gets consumed by whichever decode path the fuzzer picks.
             * The anchor (unsubscribe) matches the original PoC route; the
             * other cases open the H2 (PUBLISH) and sibling routes into the
             * same MqttClient_DecodePacket funnel. */
            size_t iterations = 0;
            try {
                while (iterations++ < 16 && recvPos < recvData.size()) {
                    uint8_t op;
                    try {
                        op = ds.Get<uint8_t>();
                    } catch ( ... ) {
                        break;
                    }
                    switch (op % 6) {
                        case 0: unsubscribe(); break;   /* anchor */
                        case 1: wait_message(); break;  /* H2: PUBLISH via WaitMessage */
                        case 2: publish(); break;       /* H2/H3: PUBLISH + QoS resp */
                        case 3: subscribe(); break;     /* H1: SUBSCRIBE_ACK */
                        case 4: ping(); break;
                        default:
                        #ifdef WOLFMQTT_V5
                            auth();
                        #else
                            unsubscribe();
                        #endif
                            break;
                    }
                }
            } catch ( ... ) { }

            /* ensure the anchor route is always exercised at least once so the
             * recorded PoC still reaches MqttClient_Unsubscribe -> DecodePacket */
            if (iterations == 0) {
                unsubscribe();
            }
        }
};

static int mqtt_recv(void *context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    Harness* h = static_cast<Harness*>(context);
    return h->recv(buf, buf_len);
}
static int mqtt_write(void *context, const byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms; (void)buf;
    Harness* h = static_cast<Harness*>(context);
    return h->write(buf_len);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    fuzzing::datasource::Datasource ds(data, size);

    try {
        Harness harness(ds);
        if (!harness.Initialize()) {
            return 0;
        }
        harness.Run();
    } catch ( ... ) {
        /* datasource ran out / rejected; nothing to report */
    }

    return 0;
}
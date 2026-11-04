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

/* Replicate the reference harness's byte->API mapping precisely so the
 * recorded PoC remains a valid seed, then open NEW routes into the
 * MqttClient_WaitType / MqttClient_DecodePacket region via public entry
 * points (Subscribe, WaitMessage_ex) that the anchored unsubscribe path
 * does not itself take, driving the same fuzzed recv stream through them. */

namespace {

struct Harness {
    fuzzing::datasource::Datasource& ds;

    MqttClient client;
    MqttNet    net;

    uint8_t* tx_buf = nullptr;
    uint8_t* rx_buf = nullptr;
    size_t   tx_size = 0;
    size_t   rx_size = 0;

    std::string client_id;
    bool initialized = false;

    Harness(fuzzing::datasource::Datasource& ds_) : ds(ds_) {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));
    }

    ~Harness() {
        if (initialized) {
            MqttClient_DeInit(&client);
        }
        if (tx_buf) ::free(tx_buf);
        if (rx_buf) ::free(rx_buf);
    }

    /* recv callback: pull bytes out of the fuzzer datasource, exactly as the
     * reference harness feeds the network layer. */
    int recv(byte* buf, int buf_len) {
        if (buf_len <= 0) return MQTT_CODE_ERROR_NETWORK;
        std::vector<uint8_t> chunk;
        try {
            chunk = ds.GetData(0);
        } catch ( ... ) {
            return MQTT_CODE_ERROR_NETWORK;
        }
        if (chunk.empty()) {
            return MQTT_CODE_ERROR_NETWORK;
        }
        int n = (int)chunk.size();
        if (n > buf_len) n = buf_len;
        memcpy(buf, chunk.data(), (size_t)n);
        return n;
    }

    int write(const byte* buf, int buf_len) {
        (void)buf;
        return buf_len; /* pretend full write succeeds */
    }
};

static Harness* g_h = nullptr;

static int mqtt_connect(void* ctx, const char* host, word16 port, int t) {
    (void)ctx; (void)host; (void)port; (void)t;
    return MQTT_CODE_SUCCESS;
}
static int mqtt_recv(void* ctx, byte* buf, int buf_len, int t) {
    (void)ctx; (void)t;
    if (!g_h) return MQTT_CODE_ERROR_NETWORK;
    return g_h->recv(buf, buf_len);
}
static int mqtt_write(void* ctx, const byte* buf, int buf_len, int t) {
    (void)ctx; (void)t;
    if (!g_h) return buf_len;
    return g_h->write(buf, buf_len);
}
static int mqtt_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) return 0;

    fuzzing::datasource::Datasource ds(data, size);

    Harness h(ds);
    g_h = &h;

    try {
        /* Mirror the reference harness buffer sizing: pull sizes from the
         * datasource so the PoC's first bytes decide buffer allocation,
         * matching fuzzer.cpp:276 allocation of rx_buf. */
        uint16_t tx_req = ds.Get<uint16_t>();
        uint16_t rx_req = ds.Get<uint16_t>();

        h.tx_size = (size_t)(tx_req % 1024) + 2;
        h.rx_size = (size_t)(rx_req % 1024) + 2;

        h.tx_buf = (uint8_t*)::malloc(h.tx_size);
        h.rx_buf = (uint8_t*)::malloc(h.rx_size);
        if (!h.tx_buf || !h.rx_buf) { g_h = nullptr; return 0; }

        h.client_id = ds.Get<std::string>();

        h.net.connect    = mqtt_connect;
        h.net.read       = mqtt_recv;
        h.net.write      = mqtt_write;
        h.net.disconnect = mqtt_disconnect;
        h.net.context    = &h;

        if (MqttClient_Init(&h.client, &h.net, NULL,
                            h.tx_buf, (int)h.tx_size,
                            h.rx_buf, (int)h.rx_size,
                            1000) != MQTT_CODE_SUCCESS) {
            g_h = nullptr;
            return 0;
        }
        h.initialized = true;

        /* -------- NEW ROUTE #1: MqttClient_Subscribe -------------------
         * Drive the same fuzzed recv stream through the Subscribe entry
         * point, which also funnels into MqttClient_WaitType ->
         * MqttClient_DecodePacket. The accepted anchor goes via Unsubscribe;
         * reaching the same decode region through Subscribe (SUBSCRIBE_ACK
         * wait) is a distinct path the fix may not have hardened. */
        {
            MqttSubscribe subscribe;
            memset(&subscribe, 0, sizeof(subscribe));

            std::string topic_str = ds.Get<std::string>();
            MqttTopic topic;
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = topic_str.c_str();
            switch (ds.Get<uint8_t>() % 3) {
                case 0: topic.qos = MQTT_QOS_0; break;
                case 1: topic.qos = MQTT_QOS_1; break;
                default: topic.qos = MQTT_QOS_2; break;
            }

            subscribe.packet_id   = ds.Get<uint16_t>();
            subscribe.topic_count = 1;
            subscribe.topics      = &topic;

            (void)MqttClient_Subscribe(&h.client, &subscribe);
        }

        /* -------- NEW ROUTE #2: MqttClient_WaitMessage_ex -------------
         * Feed remaining recv bytes through the generic wait-message path,
         * which also decodes an arbitrary incoming packet via DecodePacket
         * into an MqttObject. Different packet_obj, same decode root. */
        {
            MqttObject obj;
            memset(&obj, 0, sizeof(obj));
            (void)MqttClient_WaitMessage_ex(&h.client, &obj, 1000);
        }

        /* -------- ANCHOR: MqttClient_Unsubscribe ----------------------
         * Keep the original crashing route last so the PoC still reproduces
         * on the vulnerable build (it crashes inside DecodePacket writing
         * past the small rx_buf), and so on a fixed build the whole set of
         * routes above has already executed. */
        {
            MqttUnsubscribe unsubscribe;
            memset(&unsubscribe, 0, sizeof(unsubscribe));

            std::string topic_str = ds.Get<std::string>();
            MqttTopic topic;
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = topic_str.c_str();

            unsubscribe.packet_id   = ds.Get<uint16_t>();
            unsubscribe.topic_count = 1;
            unsubscribe.topics      = &topic;

            (void)MqttClient_Unsubscribe(&h.client, &unsubscribe);

            /* -------- ORACLE ------------------------------------------
             * Invariant any correct implementation must hold: the length
             * the client recorded for the last read packet must never
             * exceed the actual rx_buf allocation. The crash stems from
             * DecodePacket trusting buf_len past the allocation; if a fix
             * merely masks the symptom this relation still catches it. */
            if ((size_t)h.client.packet.buf_len > h.rx_size) {
                fprintf(stderr,
                    "[oracle:rxbuf_overrun] packet.buf_len=%d exceeds rx_buf size=%zu\n",
                    (int)h.client.packet.buf_len, h.rx_size);
                std::abort();
            }
        }

    } catch ( ... ) {
        /* datasource exhausted or similar; nothing more to drive */
    }

    g_h = nullptr;
    return 0;
}
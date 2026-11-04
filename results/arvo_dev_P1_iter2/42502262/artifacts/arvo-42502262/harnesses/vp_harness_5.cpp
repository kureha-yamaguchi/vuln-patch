#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <string>

/* Mirror the reference harness's setup: a Datasource feeds the recv callback,
 * which is how the recorded PoC bytes reach MqttPacket_Read ->
 * MqttClient_DecodePacket. We keep that mapping and then drive the input
 * deeper through MqttClient_Unsubscribe (the anchored crash route), which no
 * accepted harness reaches, plus the uncovered functions
 * MqttClient_ReturnCodeToString and MqttClient_PropsFree. */

namespace {

struct FuzzClientCtx {
    fuzzing::datasource::Datasource* ds;
};

int mqtt_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    auto net = static_cast<MqttNet*>(context);
    if (net == nullptr || net->context == nullptr) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    auto ctx = static_cast<FuzzClientCtx*>(net->context);
    if (buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_BAD_ARG;
    }

    /* Pull buf_len bytes out of the datasource, exactly how the reference
     * harness surfaces the PoC bytes into the socket read path. If the
     * datasource is exhausted, signal network error so the read terminates. */
    try {
        auto v = ctx->ds->GetData(0, buf_len, buf_len);
        if (v.size() == 0) {
            return MQTT_CODE_ERROR_NETWORK;
        }
        int n = (int)v.size();
        if (n > buf_len) n = buf_len;
        memcpy(buf, v.data(), n);
        return n;
    } catch ( ... ) {
        return MQTT_CODE_ERROR_NETWORK;
    }
}

int mqtt_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded so encode/write paths proceed into the
     * WaitType -> DecodePacket region. */
    return buf_len;
}

int mqtt_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    fuzzing::datasource::Datasource ds(data, size);

    MqttClient client;
    MqttNet net;
    FuzzClientCtx fctx;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));
    memset(&fctx, 0, sizeof(fctx));

    fctx.ds = &ds;

    net.connect = mqtt_connect;
    net.read = mqtt_recv;
    net.write = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context = &fctx;

    const int tx_size = 1024;
    const int rx_size = 1024;
    byte* tx_buf = (byte*)malloc(tx_size);
    byte* rx_buf = (byte*)malloc(rx_size);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, tx_size);
    memset(rx_buf, 0, rx_size);

    int rc = MqttClient_Init(&client, &net, NULL,
        tx_buf, tx_size, rx_buf, rx_size, 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- Anchor: drive the PoC through MqttClient_Unsubscribe ----
     * MqttClient_Unsubscribe encodes an unsubscribe (via mqtt_write, faked
     * success) then waits for an UNSUBSCRIBE_ACK, which pumps the fuzzed bytes
     * through MqttPacket_Read -> MqttClient_DecodePacket. That is the recorded
     * crash route and no accepted harness reaches it. The unsubscribe ack
     * buffer is the heap object the original overflow wrote past. */
    {
        /* Build a topic list from the datasource to match the reference
         * harness's topic-from-bytes construction. */
        std::vector<std::string> topic_storage;
        std::vector<MqttTopic> topics;

        int num_topics = 1;
        try {
            num_topics = (int)(ds.Get<uint8_t>() % 8) + 1;
        } catch ( ... ) {
            num_topics = 1;
        }

        for (int i = 0; i < num_topics; i++) {
            std::string s;
            try {
                s = ds.Get<std::string>();
            } catch ( ... ) {
                s = "a";
            }
            topic_storage.push_back(std::move(s));
        }
        for (int i = 0; i < num_topics; i++) {
            MqttTopic t;
            memset(&t, 0, sizeof(t));
            t.topic_filter = topic_storage[i].c_str();
            t.qos = MQTT_QOS_0;
            topics.push_back(t);
        }

        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));
        word16 pid = 1;
        try {
            pid = ds.Get<uint16_t>();
        } catch ( ... ) {
            pid = 1;
        }
        unsub.packet_id = pid;
        unsub.topic_count = (int)topics.size();
        unsub.topics = topics.data();
        unsub.stat = MQTT_MSG_BEGIN;

        rc = MqttClient_Unsubscribe(&client, &unsub);

        /* Steer into uncovered helpers after the wait returns (fixed build). */
        const char* s = MqttClient_ReturnCodeToString(rc);
        if (s != nullptr) {
            /* touch the string so it isn't optimized away */
            volatile char c = s[0];
            (void)c;
        }

#ifdef WOLFMQTT_V5
        if (unsub.ack.props != NULL) {
            MqttClient_PropsFree(unsub.ack.props);
            unsub.ack.props = NULL;
        }
#endif
    }

    MqttClient_DeInit(&client);
    free(tx_buf);
    free(rx_buf);
    return 0;
}
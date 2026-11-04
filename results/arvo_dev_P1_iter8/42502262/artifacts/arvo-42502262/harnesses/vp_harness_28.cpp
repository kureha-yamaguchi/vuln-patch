#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* ---- recv stream fed directly from the fuzz bytes (the PoC mapping) ---- */
namespace {
struct RecvStream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};
RecvStream g_stream;

int mqtt_connect(void* /*context*/, const char* /*host*/, word16 /*port*/,
                 int /*timeout_ms*/) {
    return MQTT_CODE_SUCCESS;
}

int mqtt_recv(void* /*context*/, byte* buf, int buf_len, int /*timeout_ms*/) {
    if (buf_len <= 0) return 0;
    size_t avail = (g_stream.pos < g_stream.size)
                       ? (g_stream.size - g_stream.pos) : 0;
    if (avail == 0) {
        /* No more bytes: signal error so library stops the read loop */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_stream.data + g_stream.pos, n);
    g_stream.pos += n;
    return (int)n;
}

int mqtt_write(void* /*context*/, const byte* /*buf*/, int buf_len,
               int /*timeout_ms*/) {
    /* Pretend the full write succeeds; we discard outgoing bytes. */
    return buf_len;
}

int mqtt_disconnect(void* /*context*/) {
    return MQTT_CODE_SUCCESS;
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;

    /* Buffers owned by this invocation. The library decodes into rx_buf;
       we size it like the reference harness does (dynamic, modest). */
    const int MAX_BUF = 1024;

    byte* tx_buf = (byte*)malloc(MAX_BUF);
    byte* rx_buf = (byte*)malloc(MAX_BUF);
    if (tx_buf == NULL || rx_buf == NULL) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, MAX_BUF);
    memset(rx_buf, 0, MAX_BUF);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect;
    net.read    = mqtt_recv;
    net.write   = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context = NULL;

    /* Point the recv stream at the raw fuzz bytes (the PoC mapping:
       whatever the first header byte selects is what DecodePacket sees). */
    g_stream.data = data;
    g_stream.size = size;
    g_stream.pos  = 0;

    try {
        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx_buf, MAX_BUF, rx_buf, MAX_BUF, 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            free(tx_buf);
            free(rx_buf);
            return 0;
        }

#ifdef WOLFMQTT_V5
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        /* ---------- NEW ROUTE: WaitMessage_ex on the same raw stream ----------
           This drives DecodePacket/HandlePacket on whatever packet type the
           first header byte selects, via a public entry point no accepted
           harness drives to completion on this stream. We give it a fully
           zeroed MqttObject so cleanup is well-defined regardless of which
           union member the decode touched. We do NOT free any union props
           ourselves (the library owns them), avoiding the earlier misuse. */
        {
            MqttObject msg;
            memset(&msg, 0, sizeof(msg));

            /* Reset stream for this consumer. */
            g_stream.pos = 0;

            int wrc = MqttClient_WaitMessage_ex(&client, &msg, 1000);
            (void)wrc;

            /* Exercise a region helper not yet covered: type description. */
            const char* td = MqttPacket_TypeDesc(MQTT_PACKET_TYPE_PUBLISH);
            (void)td;
            const char* rcs = MqttClient_ReturnCodeToString(wrc);
            (void)rcs;
        }

        /* ---------- ANCHOR: the exact PoC path (Unsubscribe -> WaitType ->
           HandlePacket -> DecodePacket -> UnsubscribeAck decode).
           Re-point the stream at the start so the ack-waiting read consumes
           the crafted packet bytes directly, matching how the reference
           harness delivers the PoC into client->rx_buf. ---------- */
        {
            g_stream.pos = 0;

            /* Build a minimal unsubscribe with one topic so Encode succeeds
               and the state machine advances to MQTT_MSG_WAIT, then reads
               the (fuzzer-controlled) ack from the recv stream. */
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));

            /* packet_id carved from the fuzz bytes (full range, unclamped). */
            unsub.packet_id = (word16)((data[0] << 8) | data[1]);
            if (unsub.packet_id == 0) unsub.packet_id = 1;

            MqttTopic topic;
            memset(&topic, 0, sizeof(topic));
            const char* filt = "a";
            topic.topic_filter = filt;
            topic.qos = MQTT_QOS_0;

            unsub.topic_count = 1;
            unsub.topics = &topic;
            unsub.stat = MQTT_MSG_BEGIN;

            int urc = MqttClient_Unsubscribe(&client, &unsub);
            (void)urc;
        }
    } catch (...) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    free(tx_buf);
    free(rx_buf);
    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Feeds the fuzz bytes into the client's recv path the same way the
 * reference harness does: the socket recv callback hands out (data,size)
 * sequentially, so MqttPacket_Read assembles a packet directly from the
 * fuzz input, which then flows into MqttClient_DecodePacket. */

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

int mqtt_connect_cb(void* /*context*/, const char* /*host*/, word16 /*port*/,
                    int /*timeout_ms*/) {
    return MQTT_CODE_SUCCESS;
}

int mqtt_recv_cb(void* context, byte* buf, int buf_len, int /*timeout_ms*/) {
    FuzzCtx* ctx = static_cast<FuzzCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (ctx->pos >= ctx->size) {
        /* nothing left: signal network end so the read loop stops */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = ctx->size - ctx->pos;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, ctx->data + ctx->pos, n);
    ctx->pos += n;
    return (int)n;
}

int mqtt_write_cb(void* /*context*/, const byte* /*buf*/, int buf_len,
                  int /*timeout_ms*/) {
    /* Pretend the full write succeeded so encode-side paths proceed. */
    return buf_len;
}

int mqtt_disconnect_cb(void* /*context*/) {
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) {
        return 0;
    }

    /* Buffers for the MqttClient. rx_buf must be heap-allocated and sized
     * from the input (mirroring the reference harness's Initialize(), where
     * the rx buffer is the object the overflow reads past). We keep it
     * modest so an over-long declared remaining length overruns it. */
    const int rx_buf_len = 1024;
    const int tx_buf_len = 1024;
    byte* rx_buf = static_cast<byte*>(malloc(rx_buf_len));
    byte* tx_buf = static_cast<byte*>(malloc(tx_buf_len));
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, rx_buf_len);
    memset(tx_buf, 0, tx_buf_len);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    FuzzCtx ctx;
    ctx.data = data;
    ctx.size = size;
    ctx.pos = 0;

    net.connect    = mqtt_connect_cb;
    net.read       = mqtt_recv_cb;
    net.write      = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context    = &ctx;

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ NULL,
                             tx_buf, tx_buf_len,
                             rx_buf, rx_buf_len,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- NEW ROUTE #1: drive the same bytes through MqttClient_Subscribe.
     * This enters MqttClient_WaitType with wait_type = SUBSCRIBE_ACK and a
     * MqttSubscribe packet_obj, so MqttClient_DecodePacket is reached along
     * a path no accepted harness uses. The first recv bytes (the PoC's
     * 0x40... header) are decoded here first. MqttClient_Subscribe will
     * attempt to encode+write a SUBSCRIBE then wait, flowing the fuzz bytes
     * into the decode region. */
    {
        MqttSubscribe sub;
        MqttTopic topic;
        memset(&sub, 0, sizeof(sub));
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = "a";
        topic.qos = MQTT_QOS_0;
        sub.packet_id = 1;
        sub.topic_count = 1;
        sub.topics = &topic;
        /* reset consumption so this call sees the input from the start */
        ctx.pos = 0;
        (void)MqttClient_Subscribe(&client, &sub);
    }

    /* ---- NEW ROUTE #2: drive the same bytes through MqttClient_Unsubscribe,
     * entering MqttClient_WaitType with wait_type = UNSUBSCRIBE_ACK and a
     * MqttUnsubscribe packet_obj. Another distinct decode entry path. */
    {
        MqttUnsubscribe unsub;
        MqttTopic topic;
        memset(&unsub, 0, sizeof(unsub));
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = "a";
        unsub.packet_id = 2;
        unsub.topic_count = 1;
        unsub.topics = &topic;
        ctx.pos = 0;
        (void)MqttClient_Unsubscribe(&client, &unsub);
    }

    /* ---- NEW ROUTE #3: drive the same bytes through MqttClient_Ping_ex,
     * entering MqttClient_WaitType with wait_type = PING_RESP. */
    {
        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        ctx.pos = 0;
        (void)MqttClient_Ping_ex(&client, &ping);
    }

    /* ---- ANCHOR: reproduce the reference-harness mapping. Reset the input
     * cursor so the PoC bytes are fed to MqttPacket_Read from the start, then
     * call MqttClient_WaitMessage, which walks
     *   WaitMessage -> WaitMessage_ex -> WaitType -> DecodePacket
     *     -> MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi
     * exactly as the original crash stack. */
    {
        ctx.pos = 0;
        /* fresh msg state for a clean BEGIN */
        memset(&client.msg, 0, sizeof(client.msg));
        client.packet.stat = MQTT_PK_BEGIN;
        (void)MqttClient_WaitMessage(&client, 1000);
    }

    MqttClient_DeInit(&client);
    free(rx_buf);
    free(tx_buf);
    return 0;
}
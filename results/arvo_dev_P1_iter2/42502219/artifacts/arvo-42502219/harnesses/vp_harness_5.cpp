#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Context that feeds the fuzz bytes to MqttPacket_Read via the recv callback,
 * exactly like the reference harness's wolfMQTTFuzzer::recv(). */
struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzCtx* ctx = static_cast<FuzzCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (ctx->off >= ctx->size) {
        /* No more data -> emulate a closed/no-data socket */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = ctx->size - ctx->off;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, ctx->data + ctx->off, n);
    ctx->off += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend we wrote everything so encode/send paths succeed. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0) {
        return 0;
    }

    /* Allocate rx/tx buffers sized like the reference harness's
     * Initialize(): a fixed region into which recv copies the fuzz bytes. */
    const int kBufSize = 1024;
    byte* tx_buf = static_cast<byte*>(malloc(kBufSize));
    byte* rx_buf = static_cast<byte*>(malloc(kBufSize));
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, kBufSize);
    memset(rx_buf, 0, kBufSize);

    FuzzCtx ctx;
    ctx.data = data;
    ctx.size = size;
    ctx.off  = 0;

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect    = mqtt_connect_cb;
    net.read       = mqtt_recv_cb;
    net.write      = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context    = &ctx;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, kBufSize, rx_buf, kBufSize,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Make sure the V5 property-decoding paths are enabled so that
     * MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi is live. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- ANCHOR ----
     * This is the exact route the recorded PoC exercises: MqttClient_WaitMessage
     * reads a packet (our fuzz bytes) via MqttPacket_Read and decodes it through
     * MqttClient_DecodePacket -> MqttDecode_Disconnect -> MqttDecode_Props ->
     * MqttDecode_Vbi. The recv callback hands the raw (data,size) to rx_buf the
     * same way the reference harness does. */
    rc = MqttClient_WaitMessage(&client, 1000);
    (void)rc;

    /* ---- EXPLORE: a different route into MqttClient_WaitType / DecodePacket ----
     * Reset the byte source and drive the SAME bytes in as the reply to an
     * Unsubscribe request. MqttClient_Unsubscribe calls MqttClient_WaitType with
     * wait_type = UNSUBSCRIBE_ACK; the response packet we feed is still parsed by
     * MqttClient_DecodePacket and can route into the Vbi/Props decoders of other
     * packet types. This is a public entry point not used by the anchor path. */
    {
        /* Rewind the fuzz data so the parser sees the full PoC again. */
        ctx.off = 0;
        /* Clear any state the first wait may have left. */
        client.msg.stat = (MqttMsgStat)MQTT_MSG_BEGIN;
        memset(rx_buf, 0, kBufSize);

        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        MqttTopic topics[1];
        memset(topics, 0, sizeof(topics));
        static const char topic_name[] = "a";
        topics[0].topic_filter = topic_name;
        topics[0].qos = MQTT_QOS_0;

        unsub.packet_id = (word16)((size >= 2)
            ? ((data[0] << 8) | data[1]) : 1);
        unsub.topic_count = 1;
        unsub.topics = topics;

        rc = MqttClient_Unsubscribe(&client, &unsub);
        (void)rc;
    }

    /* ---- EXPLORE: another route — Ping_ex drives WaitType with PING_RESP ---- */
    {
        ctx.off = 0;
        client.msg.stat = (MqttMsgStat)MQTT_MSG_BEGIN;
        memset(rx_buf, 0, kBufSize);

        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        rc = MqttClient_Ping_ex(&client, &ping);
        (void)rc;
    }

    free(tx_buf);
    free(rx_buf);
    return 0;
}
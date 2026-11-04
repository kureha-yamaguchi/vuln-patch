#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Root-cause exploration harness for the MqttDecode_Vbi heap-buffer-overflow.
 *
 * Original crash path:
 *   MqttClient_WaitMessage -> WaitMessage_ex -> WaitType -> DecodePacket
 *     -> MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi (OOB read)
 *
 * The root cause is that MqttDecode_Vbi / MqttDecode_Props advance a cursor
 * (buf += tmp; prop_len -= tmp) without re-validating that the remaining
 * buffer length passed down the chain stays within bounds. Any decode path
 * that feeds attacker-controlled data into MqttDecode_Props can hit it.
 *
 * This harness drives the PoC bytes through MqttClient_WaitMessage exactly the
 * way the reference harness does (the recv callback hands (data,size) to the
 * client rx_buf verbatim), anchoring the known route. It then ALSO opens new
 * routes into the same region by calling the decoder entry points directly on
 * the same bytes (MqttDecode_Publish / MqttDecode_UnsubscribeAck /
 * MqttDecode_SubscribeAck / MqttDecode_Ping / MqttDecode_ConnectAck /
 * MqttDecode_PublishResp), which no accepted harness calls and which all funnel
 * into MqttDecode_Props -> MqttDecode_Vbi via a different fixed-header type.
 */

/* --- network callback plumbing: feed the fuzz buffer into the client --- */

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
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
    if (ctx == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t avail = (ctx->pos < ctx->size) ? (ctx->size - ctx->pos) : 0;
    if (avail == 0)
        return MQTT_CODE_ERROR_NETWORK; /* stop the read loop */

    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, ctx->data + ctx->pos, n);
    ctx->pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len; /* pretend everything was written */
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* static message-arrived callback for the client */
static int mqtt_message_cb(MqttClient* client, MqttMessage* message,
                           byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    /* ----------------------------------------------------------------
     * Route A (ANCHOR): drive the bytes through the public client API,
     * reproducing the recorded PoC's path into
     * MqttClient_WaitMessage -> WaitType -> DecodePacket -> Decode_Disconnect
     * -> Decode_Props -> Decode_Vbi.
     * ---------------------------------------------------------------- */
    {
        MqttClient client;
        MqttNet    net;
        FuzzCtx    ctx;

        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));
        memset(&ctx, 0, sizeof(ctx));

        ctx.data = data;
        ctx.size = size;
        ctx.pos  = 0;

        net.connect    = mqtt_connect_cb;
        net.read       = mqtt_recv_cb;
        net.write      = mqtt_write_cb;
        net.disconnect = mqtt_disconnect_cb;
        net.context    = &ctx;

        /* rx/tx buffers sized to hold the whole input */
        size_t bufsz = size + 16;
        byte* tx_buf = (byte*)malloc(bufsz);
        byte* rx_buf = (byte*)malloc(bufsz);
        if (tx_buf == nullptr || rx_buf == nullptr) {
            free(tx_buf);
            free(rx_buf);
            return 0;
        }

        if (MqttClient_Init(&client, &net, mqtt_message_cb,
                            tx_buf, (int)bufsz,
                            rx_buf, (int)bufsz,
                            1000) == MQTT_CODE_SUCCESS) {
#ifdef WOLFMQTT_V5
            client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            /* MqttClient_Init zeroed the client; MQTT_MSG_BEGIN == 0, so the
             * message state machine starts correctly without poking .stat
             * (which is not a direct member of MqttObject). */
            (void)MqttClient_WaitMessage(&client, 1000);
        }

        free(tx_buf);
        free(rx_buf);
    }

    /* ----------------------------------------------------------------
     * Route B (NEW): hand the SAME bytes directly to the packet-level
     * decoders. Each of these calls MqttDecode_Props -> MqttDecode_Vbi
     * through a different fixed-header type, exercising the same
     * cursor-advance root cause along call paths the client route may
     * not take (and that no accepted harness calls).
     * ---------------------------------------------------------------- */
    {
        /* own mutable copy so decoders can treat it as rx_buf */
        byte* copy = (byte*)malloc(size + 1);
        if (copy == nullptr)
            return 0;
        memcpy(copy, data, size);
        copy[size] = 0;
        int len = (int)size;

#ifdef WOLFMQTT_V5
        {
            MqttPublish publish;
            memset(&publish, 0, sizeof(publish));
            publish.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            int rc = MqttDecode_Publish(copy, len, &publish);
            if (rc >= 0 && publish.props != NULL)
                MqttProps_Free(publish.props);
        }
        {
            MqttUnsubscribeAck unsub_ack;
            memset(&unsub_ack, 0, sizeof(unsub_ack));
            int rc = MqttDecode_UnsubscribeAck(copy, len, &unsub_ack);
            if (rc >= 0 && unsub_ack.props != NULL)
                MqttProps_Free(unsub_ack.props);
        }
        {
            MqttSubscribeAck sub_ack;
            memset(&sub_ack, 0, sizeof(sub_ack));
            int rc = MqttDecode_SubscribeAck(copy, len, &sub_ack);
            if (rc >= 0 && sub_ack.props != NULL)
                MqttProps_Free(sub_ack.props);
        }
        {
            MqttConnectAck conn_ack;
            memset(&conn_ack, 0, sizeof(conn_ack));
            conn_ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            int rc = MqttDecode_ConnectAck(copy, len, &conn_ack);
            if (rc >= 0 && conn_ack.props != NULL)
                MqttProps_Free(conn_ack.props);
        }
        {
            MqttPublishResp resp;
            memset(&resp, 0, sizeof(resp));
            resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            int rc = MqttDecode_PublishResp(copy, len,
                        MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);
            if (rc >= 0 && resp.props != NULL)
                MqttProps_Free(resp.props);
        }
        {
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            (void)MqttDecode_Ping(copy, len, &ping);
        }
#endif /* WOLFMQTT_V5 */

        free(copy);
    }

    return 0;
}
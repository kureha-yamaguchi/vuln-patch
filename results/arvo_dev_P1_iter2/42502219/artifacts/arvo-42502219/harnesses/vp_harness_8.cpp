#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Context carrying the fuzz input to the recv callback. */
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
    if (ctx == nullptr || buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t remain = (ctx->pos < ctx->size) ? (ctx->size - ctx->pos) : 0;
    if (remain == 0) {
        /* No more bytes to feed: emulate a closed/empty read. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, ctx->data + ctx->pos, n);
    ctx->pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Direct sibling-route exploration: drive the same bytes into the various
 * decoders that all funnel through MqttDecode_Props -> MqttDecode_Vbi. */
static void explore_decoders(const uint8_t* data, size_t size)
{
    if (size == 0)
        return;

    /* Work on a mutable heap copy so decoders that point into the buffer
     * get sanitizer-tracked bounds. */
    byte* buf = (byte*)malloc(size);
    if (buf == nullptr)
        return;
    memcpy(buf, data, size);
    int len = (int)size;

    /* MqttDecode_Disconnect (the original crash frame's decoder) */
    {
        MqttDisconnect disc;
        memset(&disc, 0, sizeof(disc));
        int rc = MqttDecode_Disconnect(buf, len, &disc);
        if (rc >= 0) {
            MqttProps_Free(disc.props);
        }
    }

    /* MqttDecode_Publish -> MqttDecode_Props -> MqttDecode_Vbi */
    {
        MqttPublish pub;
        memset(&pub, 0, sizeof(pub));
        int rc = MqttDecode_Publish(buf, len, &pub);
        if (rc >= 0) {
            MqttProps_Free(pub.props);
        }
    }

    /* MqttDecode_PublishResp for each ack-type that routes into props */
    {
        const byte types[] = {
            MQTT_PACKET_TYPE_PUBLISH_ACK,
            MQTT_PACKET_TYPE_PUBLISH_REC,
            MQTT_PACKET_TYPE_PUBLISH_REL,
            MQTT_PACKET_TYPE_PUBLISH_COMP
        };
        for (size_t i = 0; i < sizeof(types)/sizeof(types[0]); i++) {
            MqttPublishResp resp;
            memset(&resp, 0, sizeof(resp));
            int rc = MqttDecode_PublishResp(buf, len, types[i], &resp);
            if (rc >= 0) {
                MqttProps_Free(resp.props);
            }
        }
    }

    /* MqttDecode_ConnectAck -> MqttDecode_Props */
    {
        MqttConnectAck ack;
        memset(&ack, 0, sizeof(ack));
        int rc = MqttDecode_ConnectAck(buf, len, &ack);
        if (rc >= 0) {
            MqttProps_Free(ack.props);
        }
    }

    /* MqttDecode_UnsubscribeAck -> MqttDecode_Props */
    {
        MqttUnsubscribeAck uack;
        memset(&uack, 0, sizeof(uack));
        int rc = MqttDecode_UnsubscribeAck(buf, len, &uack);
        if (rc >= 0) {
            MqttProps_Free(uack.props);
        }
    }

    /* MqttDecode_SubscribeAck -> MqttDecode_Props */
    {
        MqttSubscribeAck sack;
        memset(&sack, 0, sizeof(sack));
        int rc = MqttDecode_SubscribeAck(buf, len, &sack);
        if (rc >= 0) {
            MqttProps_Free(sack.props);
        }
    }

    /* MqttDecode_Auth -> MqttDecode_Props (known-touched, but different split) */
    {
        MqttAuth au;
        memset(&au, 0, sizeof(au));
        int rc = MqttDecode_Auth(buf, len, &au);
        if (rc >= 0) {
            MqttProps_Free(au.props);
        }
    }

    free(buf);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0)
        return 0;

    /* ---- Anchor route: drive the PoC bytes through the real client path,
     * exactly as the reference harness does (recv callback feeds raw bytes
     * into client->rx_buf, then MqttClient_WaitMessage decodes). ---- */
    {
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

        /* Buffers sized to hold the whole input (mirrors Initialize's alloc). */
        int buf_len = (int)size;
        if (buf_len < MQTT_PACKET_HEADER_MIN_SIZE)
            buf_len = MQTT_PACKET_HEADER_MIN_SIZE;

        byte* tx_buf = (byte*)malloc(buf_len);
        byte* rx_buf = (byte*)malloc(buf_len);

        if (tx_buf != nullptr && rx_buf != nullptr) {
            int rc = MqttClient_Init(&client, &net, NULL,
                                     tx_buf, buf_len,
                                     rx_buf, buf_len,
                                     1000 /* cmd_timeout_ms */);
            if (rc == MQTT_CODE_SUCCESS) {
            #ifdef WOLFMQTT_V5
                client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            #endif
                /* This is the anchored call: it reads via the recv callback
                 * into client->rx_buf, then MqttClient_DecodePacket decodes,
                 * reaching MqttDecode_Disconnect -> MqttDecode_Props ->
                 * MqttDecode_Vbi for a DISCONNECT packet type (0x40 >> is a
                 * PUBLISH header; the exact dispatch is driven by the bytes). */
                MqttClient_WaitMessage(&client, 1000);

                /* Try to progress state machine again with remaining bytes,
                 * exercising re-entrant decode of trailing input. */
                MqttClient_WaitMessage(&client, 1000);
            }
        }

        if (tx_buf) free(tx_buf);
        if (rx_buf) free(rx_buf);
    }

    /* ---- Exploration route: feed the same bytes directly into the
     * individual decoders that all funnel into MqttDecode_Props /
     * MqttDecode_Vbi, so the fixed build can explore these siblings. ---- */
    explore_decoders(data, size);

    return 0;
}
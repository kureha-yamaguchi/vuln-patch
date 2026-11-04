#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H4 harness: drive the CONNECT_ACK decode path.
 *
 * Route-in: MqttClient_Connect(client, &connect)
 *   -> MqttClient_WaitType(... MQTT_PACKET_TYPE_CONNECT_ACK ...)
 *   -> MqttPacket_Read (mock transport feeds the fuzz bytes)
 *   -> MqttClient_DecodePacket (CONNECT_ACK branch)
 *   -> MqttDecode_ConnectAck (V5 property parsing)
 *
 * This is a public entry point (MqttClient_Connect) that no accepted harness
 * calls, and it reaches the crashing region through the CONNACK decoder
 * rather than the Unsubscribe-ack decoder of the PoC.
 *
 * The fuzz bytes are placed verbatim into the mock recv buffer, matching the
 * reference harness's bytes-to-API mapping (recv returns the fuzz data as the
 * server's response). The first byte of the data normally selects the packet
 * type nibble; we force it to CONNECT_ACK (0x20) so the fuzzer starts inside
 * the V5 CONNACK dialect, while the fuzzer owns remaining-length, ack flags,
 * reason code and the V5 property length/body.
 */

/* Per-input mock transport state. */
struct MockCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int mock_connect(void* context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mock_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    MockCtx* ctx = static_cast<MockCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remaining = (ctx->pos <= ctx->size) ? (ctx->size - ctx->pos) : 0;
    if (remaining == 0) {
        /* No more bytes: signal error so the read loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;
    memcpy(buf, ctx->data + ctx->pos, n);
    ctx->pos += n;
    return (int)n;
}

static int mock_write(void* context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int mock_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static bool g_wolf_init = false;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least the fixed-header minimum plus a little slack. */
    if (size < 4) {
        return 0;
    }

    if (!g_wolf_init) {
        /* wolfMQTT doesn't require a separate global init for client use;
         * wolfSSL init is handled internally when TLS is used, which we do
         * not. Mark done. */
        g_wolf_init = true;
    }

    /* Build the mock-received packet in a small-ish heap buffer so that an
     * out-of-bounds decode write is detected by ASan. We deliberately keep
     * this buffer modest relative to attacker-declared lengths. */
    const size_t kRxBufLen = 512;
    const size_t kTxBufLen = 512;

    /* Carve the server response from the fuzz input. Copy so we can force the
     * packet type nibble to CONNECT_ACK and keep everything else fuzzer-owned.
     */
    size_t pktLen = size;
    uint8_t* pkt = static_cast<uint8_t*>(malloc(pktLen));
    if (pkt == nullptr) {
        return 0;
    }
    memcpy(pkt, data, pktLen);

    /* Force first header byte to CONNECT_ACK (type nibble 0x2 in high bits).
     * The remaining-length varint and the CONNACK body (ack flags, reason
     * code, V5 property length and body) all remain fuzzer-controlled. */
    pkt[0] = (uint8_t)(MQTT_PACKET_TYPE_CONNECT_ACK << 4);

    MockCtx ctx;
    ctx.data = pkt;
    ctx.size = pktLen;
    ctx.pos = 0;

    /* Allocate client + net + buffers. */
    MqttClient* client =
        static_cast<MqttClient*>(malloc(sizeof(MqttClient)));
    MqttNet* net = static_cast<MqttNet*>(malloc(sizeof(MqttNet)));
    byte* rx_buf = static_cast<byte*>(malloc(kRxBufLen));
    byte* tx_buf = static_cast<byte*>(malloc(kTxBufLen));

    if (client == nullptr || net == nullptr || rx_buf == nullptr ||
        tx_buf == nullptr) {
        free(pkt);
        free(client);
        free(net);
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    memset(client, 0, sizeof(MqttClient));
    memset(net, 0, sizeof(MqttNet));
    memset(rx_buf, 0, kRxBufLen);
    memset(tx_buf, 0, kTxBufLen);

    net->connect = mock_connect;
    net->read = mock_recv;
    net->write = mock_write;
    net->disconnect = mock_disconnect;
    net->context = &ctx;

    int rc = MqttClient_Init(client, net, /*msgCb*/ NULL,
        tx_buf, (int)kTxBufLen,
        rx_buf, (int)kRxBufLen,
        /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(pkt);
        free(client);
        free(net);
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Select protocol level 5 so the CONNACK V5 property path is exercised. */
    client->protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Build a connect request. MqttClient_Connect will first encode+send the
     * CONNECT (mock_write swallows it), then WaitType for CONNECT_ACK, which
     * drives our fuzz bytes into MqttPacket_Read -> MqttClient_DecodePacket
     * -> MqttDecode_ConnectAck. */
    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "fz";
#ifdef WOLFMQTT_V5
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Anchored call: public entry point driving the CONNECT_ACK decode. */
    (void)MqttClient_Connect(client, &connect);

#ifdef WOLFMQTT_V5
    /* Release any properties the decoder may have allocated. */
    if (connect.ack.props != NULL) {
        MqttClient_PropsFree(connect.ack.props);
        connect.ack.props = NULL;
    }
#endif

    free(pkt);
    free(client);
    free(net);
    free(rx_buf);
    free(tx_buf);
    return 0;
}
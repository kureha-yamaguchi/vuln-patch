#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Dummy message callback */
static int msg_cb_dummy(MqttClient *client, MqttMessage *message,
                        byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

/* Network callbacks */
static int net_connect_cb(void *context, const char* host, word16 port,
                          int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int net_disconnect_cb(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Feed the fuzz bytes into recv, mirroring the reference harness mapping:
 * the entire (data, size) buffer is the socket input, no prefix consumed. */
struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int net_recv_cb(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzCtx* ctx = static_cast<FuzzCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = (ctx->pos < ctx->size) ? (ctx->size - ctx->pos) : 0;
    if (remain == 0) {
        /* No more data: signal network error so reads terminate */
        return MQTT_CODE_ERROR_NETWORK;
    }
    int n = buf_len;
    if ((size_t)n > remain) n = (int)remain;
    memcpy(buf, ctx->data + ctx->pos, (size_t)n);
    ctx->pos += (size_t)n;
    return n;
}

static int net_write_cb(void *context, const byte* buf, int buf_len,
                        int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

#define TX_BUF_SIZE 1024
#define RX_BUF_SIZE 1024

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0) {
        return 0;
    }

    MqttClient client;
    MqttNet net;
    static uint8_t tx_buf[TX_BUF_SIZE];
    static uint8_t rx_buf[RX_BUF_SIZE];

    FuzzCtx ctx;
    ctx.data = data;
    ctx.size = size;
    ctx.pos = 0;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = net_connect_cb;
    net.read = net_recv_cb;
    net.write = net_write_cb;
    net.disconnect = net_disconnect_cb;
    net.context = &ctx;

    try {
        int rc = MqttClient_Init(&client, &net, msg_cb_dummy,
                                 tx_buf, TX_BUF_SIZE,
                                 rx_buf, RX_BUF_SIZE,
                                 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            return 0;
        }

#ifdef WOLFMQTT_V5
        /* Ensure v5 property decoding is active so DISCONNECT/CONNACK/etc.
         * take the MqttDecode_Props path that reaches MqttDecode_Vbi. */
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        /* Make sure the message state machine starts fresh. */
        client.msg.stat = MQTT_MSG_BEGIN;
        client.packet.stat = MQTT_PK_BEGIN;

        /* Drive the wait loop: this reads the packet from our recv callback
         * (the raw fuzz bytes), decodes the fixed header to get the packet
         * type, and dispatches into MqttDecode_* for that type. The PoC's
         * first byte (0x40 => DISCONNECT) routes to MqttDecode_Disconnect ->
         * MqttDecode_Props -> MqttDecode_Vbi; mutations that set the type to
         * 0x20 (CONNACK) route to MqttDecode_ConnectAck -> MqttDecode_Props
         * -> MqttDecode_Vbi (H2), and other v5 types reach the sibling
         * decoders. The fuzzer owns props_len and property bytes. */
        (void)MqttClient_WaitMessage(&client, 1000);
    } catch (...) {
        return 0;
    }

    return 0;
}
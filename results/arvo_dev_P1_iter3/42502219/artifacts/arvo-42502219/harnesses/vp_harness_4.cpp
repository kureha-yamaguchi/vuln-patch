#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Context carrying the fuzz-provided rx bytes into the recv callback.
   This mirrors the reference harness's approach of feeding (data,size)
   into the network recv path, which is how the recorded PoC becomes a
   valid seed. */
struct FuzzNetCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzNetCtx* ctx = static_cast<FuzzNetCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = ctx->size - ctx->pos;
    if (remain == 0) {
        /* No more bytes -> emulate network error/EOF */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, ctx->data + ctx->pos, n);
    ctx->pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_msg_cb(MqttClient* client, MqttMessage* message,
                       byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    /* Allocate rx/tx buffers sized to the input. MqttClient_DecodePacket
       requires at least MQTT_PACKET_HEADER_MIN_SIZE bytes. */
    const int buf_len = (int)(size > 0x4000 ? 0x4000 : size);
    if (buf_len < (int)MQTT_PACKET_HEADER_MIN_SIZE) {
        return 0;
    }

    byte* rx_buf = (byte*)malloc(buf_len);
    byte* tx_buf = (byte*)malloc(buf_len);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    FuzzNetCtx ctx;
    ctx.data = data;
    ctx.size = size;
    ctx.pos = 0;

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &ctx;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, fuzz_msg_cb,
                             rx_buf, buf_len, tx_buf, buf_len, 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure v5 property parsing path is active so MqttDecode_Props runs. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* H2 route exploration: drive the raw bytes through the generic
       wait path. MqttClient_WaitMessage -> WaitType -> DecodePacket
       dispatches on rx_buf[0]'s packet type. The PoC's first byte
       (0x40 = DISCONNECT in the recorded crash) still reaches the same
       MqttDecode_Props/MqttDecode_Vbi region; mutations that set the
       header to AUTH (0xF0) take the MqttDecode_Auth sibling path, which
       makes the SAME unchecked props_len/buf_len assumption. We do NOT
       re-encode or clamp the controlling fields - the fuzzer carves them
       by mutating the raw stream fed verbatim into recv. */
    MqttClient_WaitMessage(&client, 1000);

    /* Re-entrant / repeated use: drive the remaining buffered bytes
       again to exercise the decode region along a second call path. */
    MqttClient_WaitMessage(&client, 1000);

    free(rx_buf);
    free(tx_buf);
    return 0;
}
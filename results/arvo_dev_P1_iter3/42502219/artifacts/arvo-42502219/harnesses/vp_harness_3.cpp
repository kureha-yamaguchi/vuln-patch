#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Context carries the fuzzer-supplied packet buffer into the recv callback,
 * so MqttPacket_Read receives our bytes as if read from the socket. */
struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t off;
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
    FuzzCtx* ctx = static_cast<FuzzCtx*>(context);
    if (ctx == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t remain = (ctx->off < ctx->size) ? (ctx->size - ctx->off) : 0;
    if (remain == 0)
        return MQTT_CODE_ERROR_NETWORK; /* no more data -> abort read */

    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;
    memcpy(buf, ctx->data + ctx->off, n);
    ctx->off += n;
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
    if (size < 2)
        return 0;

    /* Buffers for the client. rx_buf must be heap-allocated so ASAN can
     * catch reads past its end (the root cause of the overflow). Size it to
     * the fuzz input so that a crafted props_len can exceed the valid data. */
    size_t rx_size = size;
    if (rx_size < 2) rx_size = 2;

    byte* tx_buf = (byte*)malloc(1024);
    byte* rx_buf = (byte*)malloc(rx_size);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    FuzzCtx ctx;
    ctx.data = data;
    ctx.size = size;
    ctx.off = 0;

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.context = &ctx;
    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, fuzz_msg_cb,
        tx_buf, 1024, rx_buf, (int)rx_size, 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* H2 route: drive the generic WaitMessage path. The fuzzer input is the
     * raw rx byte stream delivered via the recv callback into MqttPacket_Read,
     * then MqttClient_DecodePacket dispatches on rx_buf[0] packet type. A
     * first byte of 0xF0 (AUTH) reaches MqttDecode_Auth -> MqttDecode_Props ->
     * MqttDecode_Vbi with the same unchecked length arithmetic as the PoC's
     * DISCONNECT path. We leave the type byte under full mutator control so
     * libFuzzer can explore AUTH and sibling packet types. */
    (void)MqttClient_WaitMessage(&client, 1000);

    free(tx_buf);
    free(rx_buf);
    return 0;
}
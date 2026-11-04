#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Context carried through the MqttNet callbacks so that MqttPacket_Read()
 * pulls the fuzzer-provided bytes into client->rx_buf. */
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
    if (ctx == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = (ctx->off < ctx->size) ? (ctx->size - ctx->off) : 0;
    if (remain == 0) {
        /* No more data: signal network error to end the wait loop. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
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

static void fuzz_msg_cb(MqttClient* client, MqttMessage* msg,
                        byte msg_new, byte msg_done)
{
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    /* Anchor: feed the fuzz bytes straight into the rx buffer the same way
     * the reference harness does (raw bytes, no length prefix, no
     * re-encoding). The first byte selects the MQTT packet type; to steer
     * H2 (MqttDecode_Auth) we force the top nibble to AUTH (0xF) while
     * leaving the lower nibble and everything else under fuzzer control.
     *
     * We do NOT clamp remain_len or props_len; those are carved directly
     * out of the fuzz stream (bytes 1..) by the real decoder, so libFuzzer
     * owns the full range of the controlling fields. */

    /* Build a mutable copy of the input and override the packet type. */
    std::vector<uint8_t> buf(data, data + size);
    /* Preserve the low nibble (flags) from the fuzzed first byte, set the
     * high nibble to AUTH. This drives DecodePacket's switch to the AUTH
     * case -> MqttDecode_Auth -> MqttDecode_Vbi/MqttDecode_Props. */
    buf[0] = (uint8_t)((MQTT_PACKET_TYPE_AUTH << 4) | (buf[0] & 0x0F));

    FuzzCtx ctx;
    ctx.data = buf.data();
    ctx.size = buf.size();
    ctx.off  = 0;

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &ctx;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    /* rx/tx buffers sized to the input so the decoder operates over a
     * heap region whose end the overrun can reach. */
    int tx_buf_len = (int)buf.size() + 16;
    int rx_buf_len = (int)buf.size() + 16;
    byte* tx_buf = (byte*)malloc((size_t)tx_buf_len);
    byte* rx_buf = (byte*)malloc((size_t)rx_buf_len);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, fuzz_msg_cb,
                             tx_buf, tx_buf_len,
                             rx_buf, rx_buf_len,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure the V5 property-decoding paths are active. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Direct route into the crash region: WaitMessage -> WaitType ->
     * DecodePacket -> MqttDecode_Auth -> MqttDecode_Props ->
     * MqttDecode_Vbi. */
    (void)MqttClient_WaitMessage(&client, 1000);

    /* Explore: re-drive the same parsed state through a second wait, and
     * through the AUTH-specific entry point, to open sibling call paths
     * that share the same unchecked-bound root cause. */
    ctx.off = 0;
    (void)MqttClient_WaitMessage(&client, 1000);

    free(tx_buf);
    free(rx_buf);
    return 0;
}
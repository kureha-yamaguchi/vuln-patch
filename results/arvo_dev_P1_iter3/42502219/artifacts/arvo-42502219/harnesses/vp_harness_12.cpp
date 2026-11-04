#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Feed-buffer state for the recv callback: we hand the decoder the raw fuzz
 * bytes as if they came off the socket. */
struct FeedCtx {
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
    FeedCtx* ctx = static_cast<FeedCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = (ctx->off < ctx->size) ? (ctx->size - ctx->off) : 0;
    if (remain == 0) {
        /* No more data: signal error so WaitType stops rather than spins. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    int n = buf_len;
    if ((size_t)n > remain) n = (int)remain;
    memcpy(buf, ctx->data + ctx->off, (size_t)n);
    ctx->off += (size_t)n;
    return n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least the MQTT fixed header minimum. */
    if (size < 2) {
        return 0;
    }

    /* Carve a controlling header byte so libFuzzer can steer the packet type.
     * H4 targets PUBLISH (0x30). We force the top nibble to the PUBLISH type
     * while letting the fuzzer control the low bits (flags/QoS) and the rest
     * of the stream unchanged, so the PoC seed remains a valid mutation base.
     *
     * We build a working copy of the stream; the first byte's packet-type
     * nibble is overwritten with PUBLISH, everything else is passed through
     * verbatim (same bytes-to-API mapping as the reference harness, which
     * hands the raw bytes to the socket recv path). */
    const size_t pkt_len = size;
    uint8_t* pkt = static_cast<uint8_t*>(malloc(pkt_len));
    if (pkt == nullptr) {
        return 0;
    }
    memcpy(pkt, data, pkt_len);

    /* Steer this harness into MqttDecode_Publish -> MqttDecode_Props.
     * Keep the low nibble from the fuzz input so flags/QoS vary freely. */
    pkt[0] = (uint8_t)((MQTT_PACKET_TYPE_PUBLISH << 4) | (pkt[0] & 0x0F));

    /* --- Set up a real MqttClient driven by the fuzzed byte stream. --- */
    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    FeedCtx fctx;
    fctx.data = pkt;
    fctx.size = pkt_len;
    fctx.off  = 0;

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &fctx;

    /* Allocate rx/tx buffers large enough to hold the whole packet; this is
     * the "allocated at Initialize()" buffer named in the crash report. */
    int buf_len = (int)pkt_len;
    if (buf_len < MQTT_PACKET_HEADER_MIN_SIZE) {
        buf_len = MQTT_PACKET_HEADER_MIN_SIZE;
    }
    byte* tx_buf = static_cast<byte*>(malloc((size_t)buf_len));
    byte* rx_buf = static_cast<byte*>(malloc((size_t)buf_len));
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        free(pkt);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, buf_len,
                             rx_buf, buf_len,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        free(pkt);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure V5 property decoding is active so MqttDecode_Props runs. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the fuzzed PUBLISH packet through the public WaitMessage API.
     * This routes: WaitMessage -> WaitMessage_ex -> WaitType ->
     * DecodePacket (case PUBLISH) -> MqttDecode_Publish -> MqttDecode_Props
     * -> MqttDecode_Vbi, exercising H4's unchecked per-field bound. */
    (void)MqttClient_WaitMessage(&client, 1000);

    MqttClient_DeInit(&client);

    free(tx_buf);
    free(rx_buf);
    free(pkt);
    return 0;
}
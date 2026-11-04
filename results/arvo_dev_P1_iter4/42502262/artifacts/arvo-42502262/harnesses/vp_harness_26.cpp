#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* A streaming context that hands the fuzzer bytes to the library's recv
 * callback in the same raw, un-reencoded form the reference harness does:
 * the fuzz bytes ARE the bytes the "server" sends. MqttPacket_Read will
 * parse a fixed header + remaining-length out of them and copy into
 * client->rx_buf, exactly the funnel that overflows when the declared
 * length exceeds the allocation. */
struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzCtx* ctx = static_cast<FuzzCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;
    size_t remaining = (ctx->pos < ctx->size) ? (ctx->size - ctx->pos) : 0;
    if (remaining == 0) {
        /* No more bytes: signal network end so the state machine stops. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;
    memcpy(buf, ctx->data + ctx->pos, n);
    ctx->pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written so encode paths succeed. */
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    /* Carve a controlling prefix that steers the CONNACK path but DO NOT
     * clamp the length/property fields -- the fuzzer owns the remaining
     * bytes which become the server's CONNACK verbatim.
     *
     * We deliberately keep buffer sizes modest so a fuzzer-declared
     * remaining-length larger than rx_buf overflows the same rx_buf the
     * PoC overflows, but reached through the CONNECT_ACK decode branch
     * (MqttDecode_ConnectAck / V5 property decode) instead of the
     * UNSUBSCRIBE_ACK branch. */

    /* First byte selects the rx buffer size class (small buffers make the
     * unchecked-remaining-length assumption easier to violate). */
    const uint8_t szsel = data[0];
    /* Range of plausible-but-small buffer sizes. */
    static const int kSizes[] = { 16, 32, 64, 128, 256, 512, 1024, 2048 };
    const int rx_size = kSizes[szsel % (sizeof(kSizes) / sizeof(kSizes[0]))];
    const int tx_size = 1024;

    /* The remaining input is the stream the mock transport returns. We
     * splice a CONNACK (0x20) fixed-header type nibble in front so the
     * library takes the CONNECT_ACK branch, but let the fuzzer own the
     * remaining-length varint, ack flags, reason code and V5 property
     * length/body that follow. This is the "build the container, splice
     * the fuzz bytes into the fields that matter" requirement. */
    const uint8_t* payload = data + 1;
    size_t payload_len = size - 1;

    /* Construct the server stream: [0x20][fuzz-controlled bytes...].
     * data[1] onward is passed through unchanged so the recorded PoC's
     * body bytes flow into the decoder un-reencoded. */
    size_t stream_len = payload_len + 1;
    uint8_t* stream = static_cast<uint8_t*>(malloc(stream_len));
    if (stream == nullptr) {
        return 0;
    }
    stream[0] = MQTT_PACKET_TYPE_CONNECT_ACK << 4; /* 0x20 */
    memcpy(stream + 1, payload, payload_len);

    FuzzCtx ctx;
    ctx.data = stream;
    ctx.size = stream_len;
    ctx.pos = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &ctx;

    uint8_t* tx_buf = static_cast<uint8_t*>(malloc(tx_size));
    uint8_t* rx_buf = static_cast<uint8_t*>(malloc(rx_size));
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(stream);
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, tx_size,
                             rx_buf, rx_size,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(stream);
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Drive the V5 property-decode path inside MqttDecode_ConnectAck. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Build a CONNECT request. The content barely matters: encoding goes
     * to the mock write (which always "succeeds"), after which Connect
     * transitions into MqttClient_WaitType(CONNECT_ACK) -> MqttPacket_Read
     * -> MqttClient_DecodePacket -> MqttDecode_ConnectAck, the H4 route. */
    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "fuzz";
#ifdef WOLFMQTT_V5
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* This is the anchored call: it funnels into the CONNECT_ACK decode
     * branch, where a fuzzer-declared remaining-length / property length
     * larger than rx_size overflows the same rx_buf the PoC overflows,
     * reached through a distinct public entry point and decode branch. */
    rc = MqttClient_Connect(&client, &connect);
    (void)rc;

    /* Release any V5 props the decode may have allocated into the ack. */
#ifdef WOLFMQTT_V5
    if (connect.ack.props != NULL) {
        MqttClient_PropsFree(connect.ack.props);
    }
#endif

    free(stream);
    free(tx_buf);
    free(rx_buf);
    return 0;
}
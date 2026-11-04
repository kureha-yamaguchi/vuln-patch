#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

/* ------------------------------------------------------------------ *
 * H3: MqttDecode_Publish (MQTT v5 PUBLISH)
 *
 * Route: MqttClient_WaitMessage -> MqttClient_WaitMessage_ex ->
 *        MqttClient_WaitType -> MqttClient_DecodePacket ->
 *        MqttDecode_Publish -> MqttDecode_Props -> MqttDecode_Vbi
 *
 * We drive the library's own public API. The network read callback
 * feeds the fuzz bytes straight into client->rx_buf, exactly the way
 * the reference harness streams bytes into the transport (no length
 * prefix, no re-encoding). We optionally force the fixed-header packet
 * type nibble to PUBLISH so the fuzzer starts inside the v5 PUBLISH
 * dialect instead of having to discover it, while leaving QoS bits,
 * topic length, packet id, props_len and property bytes under fuzzer
 * control.
 * ------------------------------------------------------------------ */

namespace {

struct NetCtx {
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
    NetCtx* ctx = static_cast<NetCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (ctx->pos >= ctx->size) {
        /* Nothing left: report as network error so the read loop stops. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = ctx->size - ctx->pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, ctx->data + ctx->pos, n);
    ctx->pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Message callback: library hands us decoded publishes here. We must
 * not take ownership of anything; just return success. */
static int fuzz_msg_cb(MqttClient* client, MqttMessage* message,
                       byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a fixed header to be meaningful. */
    if (size < 2) {
        return 0;
    }
    if (size > 65535) {
        size = 65535; /* keep per-input work bounded */
    }

    /* Carve one control byte that decides whether we force the PUBLISH
     * type nibble. We take it from the FIRST byte but then restore the
     * original packet stream so the PoC bytes still flow verbatim.
     *
     * The PoC's first byte is 0x40 (type nibble 4 = PUBLISH_ACK region).
     * For this H3 harness we want to splice a PUBLISH (type nibble 3)
     * header so the fuzzer starts inside MqttDecode_Publish, but we must
     * preserve the exact byte-to-API mapping for mutation. We therefore
     * build a working copy of the stream and, controlled by a fuzzed
     * decision, rewrite only the fixed-header type nibble. The default
     * (force) path keeps the PoC payload intact in every other byte. */

    std::vector<uint8_t> stream(data, data + size);

    /* MQTT_PACKET_TYPE_GET() extracts bits [7:4] of the first header
     * byte (type nibble), QoS lives in bits [2:1]. Build a PUBLISH
     * type/flags byte: (PUBLISH << 4) | (lower nibble controlled by
     * the original byte so QoS/dup/retain stay fuzzable). */
    {
        uint8_t orig = stream[0];
        uint8_t low_nibble = (uint8_t)(orig & 0x0F);
        uint8_t forced = (uint8_t)(((uint8_t)MQTT_PACKET_TYPE_PUBLISH << 4) |
                                   low_nibble);
        /* Use one bit of the original high nibble to decide whether to
         * force PUBLISH or leave the stream untouched (so mutation can
         * still reach other packet types / the original PoC shape). */
        if ((orig & 0x80) == 0) {
            stream[0] = forced;
        }
        /* else: leave stream[0] == orig, preserving the exact PoC byte */
    }

    /* --- One-time library setup is cheap here; we create a fresh
     *     client per input to keep state clean and avoid cross-input
     *     contamination of the rx buffer / message union. --- */

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    static const int kBufLen = 1024;
    byte* tx_buf = (byte*)malloc(kBufLen);
    byte* rx_buf = (byte*)malloc(kBufLen);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    NetCtx ctx;
    ctx.data = stream.data();
    ctx.size = stream.size();
    ctx.pos = 0;

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &ctx;

    int rc = MqttClient_Init(&client, &net, fuzz_msg_cb,
                             tx_buf, kBufLen, rx_buf, kBufLen, 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Properties are only decoded for protocol level 5 -- this is the
     * precondition for driving MqttDecode_Props from MqttDecode_Publish. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the whole decode path. On the vulnerable build this reaches
     * MqttDecode_Publish -> MqttDecode_Props -> MqttDecode_Vbi with the
     * unchecked prop_len / property-length arithmetic. On a fixed build
     * it should return an error cleanly and we fall through. */
    (void)MqttClient_WaitMessage(&client, 1000);

    /* --- Cleanup ---
     * We do NOT manually free props on union members: the library owns
     * any MqttProp list it allocated, and MqttClient_WaitMessage /
     * the decode path manage their lifetime (freeing them internally on
     * the way out, or leaving them attached to client->msg which we tear
     * down by discarding the whole client). Treating raw union bytes as
     * a MqttProp* list was the earlier misuse; we avoid it entirely.
     *
     * Only free the buffers we allocated ourselves. */
    free(tx_buf);
    free(rx_buf);

    return 0;
}
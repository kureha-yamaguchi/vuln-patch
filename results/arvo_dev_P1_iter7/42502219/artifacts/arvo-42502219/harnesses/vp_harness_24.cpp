#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* Per-input network stream state: the fuzzer bytes ARE the incoming
 * network data, served byte-for-byte to the MQTT client's recv callback,
 * exactly as the reference harness serves them from its Datasource. */
namespace {

struct NetStream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static NetStream g_net;

int fuzz_connect(void* ctx, const char* host, word16 port, int t) {
    (void)ctx; (void)host; (void)port; (void)t;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* ctx, byte* buf, int buf_len, int t) {
    (void)ctx; (void)t;
    if (buf_len <= 0) return 0;
    size_t avail = g_net.size - g_net.pos;
    if (avail == 0) {
        /* No more data: signal error so the client stops waiting instead
         * of spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_net.data + g_net.pos, n);
    g_net.pos += n;
    return (int)n;
}

int fuzz_write(void* ctx, const byte* buf, int buf_len, int t) {
    (void)ctx; (void)buf; (void)t;
    return buf_len;
}

int fuzz_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

struct Harness {
    MqttClient client;
    MqttNet    net;
    byte*      tx_buf;
    byte*      rx_buf;
    int        tx_len;
    int        rx_len;
    bool       inited;
};

static Harness g_h;

static bool ensure_init() {
    if (g_h.inited) return true;

    memset(&g_h, 0, sizeof(g_h));

    g_h.rx_len = 1024;
    g_h.tx_len = 1024;
    g_h.rx_buf = (byte*)malloc(g_h.rx_len);
    g_h.tx_buf = (byte*)malloc(g_h.tx_len);
    if (!g_h.rx_buf || !g_h.tx_buf) return false;

    memset(&g_h.net, 0, sizeof(g_h.net));
    g_h.net.connect    = fuzz_connect;
    g_h.net.read       = fuzz_recv;
    g_h.net.write      = fuzz_write;
    g_h.net.disconnect = fuzz_disconnect;
    g_h.net.context    = &g_h;

    int rc = MqttClient_Init(&g_h.client, &g_h.net, NULL,
                             g_h.tx_buf, g_h.tx_len,
                             g_h.rx_buf, g_h.rx_len,
                             1000);
    if (rc != MQTT_CODE_SUCCESS) return false;

#ifdef WOLFMQTT_V5
    /* MQTT v5 so that property decoding (MqttDecode_Props/MqttDecode_Vbi)
     * runs — this is the dialect the root cause lives in. */
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_h.inited = true;
    return true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;
    if (!ensure_init()) return 0;

    /* Anchor: feed the fuzzer bytes as the raw network stream, exactly
     * the way the reference harness's recv callback serves its Datasource
     * bytes to the client. No re-encoding, no length prefix. */
    g_net.data = data;
    g_net.size = size;
    g_net.pos  = 0;

#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Reset the per-input message/packet state so the client starts a
     * fresh wait each invocation. These are plain value fields on the
     * client object; no library-owned buffers are freed here. */
    memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));
    g_h.client.packet.stat    = MQTT_PK_BEGIN;
    g_h.client.packet.buf_len = 0;
    g_h.client.read.pos       = 0;
    g_h.client.read.len       = 0;
    g_h.client.write.pos      = 0;
    g_h.client.write.len      = 0;

    /* EXPLORE / ROUTE-IN (H3):
     * MqttClient_WaitMessage -> WaitMessage_ex -> WaitType ->
     * MqttPacket_Read (fills rx_buf from our recv stream) ->
     * MqttClient_DecodePacket.
     *
     * The packet-type nibble in the first served byte selects which
     * MqttDecode_* runs. For this harness we want the v5 PUBLISH path
     * (MqttDecode_Publish: topic, packet id, props VBI, MqttDecode_Props),
     * but the byte is fuzzer-controlled so mutations reach every decoder,
     * including the PUBLISH route named in H3.
     *
     * We call WaitMessage repeatedly: the recv callback keeps serving the
     * remaining fuzzer bytes, so a single input can decode a sequence of
     * frames and drive the same parsed state through multiple decode
     * passes before the stream is exhausted. */
    for (int i = 0; i < 8; i++) {
        int rc = MqttClient_WaitMessage(&g_h.client, 1000);
        if (rc <= 0) {
            /* Reset state for a potential next frame in the same stream. */
            memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));
            g_h.client.packet.stat    = MQTT_PK_BEGIN;
            g_h.client.packet.buf_len = 0;
            g_h.client.read.pos       = 0;
            g_h.client.read.len       = 0;
            if (g_net.pos >= g_net.size)
                break;
            /* If we didn't make progress, stop to avoid spinning. */
        }
    }

    return 0;
}
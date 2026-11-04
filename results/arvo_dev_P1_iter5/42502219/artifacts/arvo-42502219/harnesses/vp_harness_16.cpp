#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* ---- feed buffer drained by the recv callback ---- */
static const uint8_t* g_feed = nullptr;
static size_t g_feed_len = 0;
static size_t g_feed_pos = 0;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = (g_feed_pos < g_feed_len) ? (g_feed_len - g_feed_pos) : 0;
    if (remain == 0) {
        /* nothing left: signal error so the client stops reading */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_feed + g_feed_pos, n);
    g_feed_pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- persistent library state, initialised once ---- */
static bool g_inited = false;
static MqttClient g_client;
static MqttNet g_net;
static byte* g_tx_buf = nullptr;
static byte* g_rx_buf = nullptr;
static const int kBufLen = 1024;

static bool EnsureInit(void) {
    if (g_inited) return true;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_tx_buf = (byte*)malloc(kBufLen);
    g_rx_buf = (byte*)malloc(kBufLen);
    if (!g_tx_buf || !g_rx_buf) return false;

    g_net.connect = fuzz_connect;
    g_net.read = fuzz_recv;
    g_net.write = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net, nullptr,
                             g_tx_buf, kBufLen,
                             g_rx_buf, kBufLen,
                             1000);
    if (rc != MQTT_CODE_SUCCESS) return false;

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_inited = true;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;
    if (!EnsureInit()) return 0;

    /*
     * ANCHOR: feed the fuzz bytes to the client's recv callback exactly as
     * the reference harness does -- MqttClient_WaitMessage reads from the
     * network (our recv), MqttPacket_Read assembles a packet into rx_buf,
     * and MqttClient_DecodePacket dispatches on the first-byte packet type.
     *
     * The recorded PoC's first byte 0x40 selects the DISCONNECT-ish path that
     * the original crash used; keeping the exact bytes preserves that anchor.
     */

    /* EXPLORE (H5): bias one mutated copy toward the AUTH route (0xF0) so the
     * fuzzer starts inside the v5-AUTH dialect: MqttDecode_Auth -> VBI reason
     * code / props_len -> MqttDecode_Props -> MqttDecode_Vbi. We decide the
     * route from a carved control byte, but we never clamp the length fields
     * that drive the wrapped buf_len -- those come straight from the payload.
     */
    uint8_t route_sel = data[0];

    /* Build the stream fed to recv. First try the raw bytes (anchor). */
    g_feed = data;
    g_feed_len = size;
    g_feed_pos = 0;

    /* reset per-iteration client read/packet progress without touching
       unknown members: a fresh Init-like reset of the parsing state. The
       simplest safe reset is to re-point the message object to zero. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));

    /* Drive the generic wait path with the raw PoC bytes (the anchor). */
    (void)MqttClient_WaitMessage(&g_client, 1000);

    /*
     * Second pass: splice an AUTH container so the parser enters
     * MqttDecode_Auth. We craft:
     *   byte0 : 0xF0  (AUTH packet type)
     *   byte1+: remaining-length VBI + reason code + props_len VBI + props
     * and let the fuzzer own every field after the fixed magic byte.
     */
    if (size >= 3) {
        static std::vector<uint8_t> authbuf;
        authbuf.clear();
        authbuf.reserve(size + 1);
        authbuf.push_back(0xF0);          /* AUTH fixed header type/flags */
        /* splice the fuzz payload (minus its own first byte) as the body:
           remaining-length VBI, reason code, props_len VBI, property bytes.
           No clamping -- props_len and the length prefixes are attacker-owned. */
        for (size_t i = 1; i < size; i++) {
            authbuf.push_back(data[i]);
        }

        g_feed = authbuf.data();
        g_feed_len = authbuf.size();
        g_feed_pos = 0;

        memset(&g_client.msg, 0, sizeof(g_client.msg));

        /* Route H5: drive the AUTH-specific decode through the public client
           API.  MqttClient_Auth sends then waits for the AUTH reply, whose
           bytes come from our recv callback and are decoded by
           MqttDecode_Auth -> MqttDecode_Props -> MqttDecode_Vbi. */
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        (void)MqttClient_Auth(&g_client, &auth);

#ifdef WOLFMQTT_V5
        if (auth.props != nullptr) {
            MqttProps_Free(auth.props);
            auth.props = nullptr;
        }
#endif
    }

    /* Third pass: feed the AUTH container straight through WaitMessage too,
       so the fuzzer can reach MqttDecode_Auth via the generic dispatch
       (DecodePacket's AUTH case) as well as the dedicated entry point. */
    if ((route_sel & 0x01) && size >= 3) {
        static std::vector<uint8_t> authbuf2;
        authbuf2.clear();
        authbuf2.reserve(size + 1);
        authbuf2.push_back(0xF0);
        for (size_t i = 1; i < size; i++) authbuf2.push_back(data[i]);

        g_feed = authbuf2.data();
        g_feed_len = authbuf2.size();
        g_feed_pos = 0;

        memset(&g_client.msg, 0, sizeof(g_client.msg));
        (void)MqttClient_WaitMessage(&g_client, 1000);
    }

    g_feed = nullptr;
    g_feed_len = 0;
    g_feed_pos = 0;
    return 0;
}
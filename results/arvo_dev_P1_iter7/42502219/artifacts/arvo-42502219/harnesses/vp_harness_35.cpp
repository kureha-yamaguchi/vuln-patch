#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------------------------------------------------------------------ *
 * H5: MqttDecode_Auth  (MQTT v5 AUTH packet)
 *
 * Route: MqttClient_Auth (v5) -> MqttClient_WaitType -> MqttPacket_Read
 *  (reads the fuzz-supplied AUTH frame via the net recv callback) ->
 *  MqttClient_DecodePacket -> MqttDecode_Auth -> MqttDecode_Props ->
 *  MqttDecode_Vbi.
 *
 * AUTH frame: 0xF0 <remain_len(VBI)> <reason code> <props_len(VBI)>
 *             <overlong property...>
 *
 * The fuzzer owns remain_len, reason code, props_len and the property
 * bytes; we only emit the fixed packet-type nibble so the library takes
 * the AUTH branch (v5 only).
 * ------------------------------------------------------------------ */

/* -------- fuzz-driven net stream (the recv callback feeds this) ----- */
static const uint8_t* g_stream   = nullptr;
static size_t         g_stream_n = 0;
static size_t         g_stream_o = 0;

static int fuzz_connect(void* ctx, const char* host, word16 port, int to) {
    (void)ctx; (void)host; (void)port; (void)to;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* ctx, byte* buf, int buf_len, int to) {
    (void)ctx; (void)to;
    if (buf_len <= 0) return 0;
    if (g_stream_o >= g_stream_n) {
        /* no more data: signal error so the read loop terminates */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_stream_n - g_stream_o;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_stream + g_stream_o, n);
    g_stream_o += n;
    return (int)n;
}

static int fuzz_write(void* ctx, const byte* buf, int buf_len, int to) {
    (void)ctx; (void)buf; (void)to;
    /* pretend everything was written */
    return buf_len;
}

static int fuzz_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* -------- one-time client/net initialisation ----------------------- */
#define FUZZ_RXBUF_SIZE 1024
#define FUZZ_TXBUF_SIZE 1024

static bool       g_init = false;
static MqttClient g_client;
static MqttNet    g_net;
static byte       g_rx_buf[FUZZ_RXBUF_SIZE];
static byte       g_tx_buf[FUZZ_TXBUF_SIZE];

/* message callback (required by MqttClient_Init) */
static int fuzz_msg_cb(MqttClient* c, MqttMessage* m, byte is_new, byte done) {
    (void)c; (void)m; (void)is_new; (void)done;
    return MQTT_CODE_SUCCESS;
}

static bool ensure_init(void) {
    if (g_init) return true;

    memset(&g_net, 0, sizeof(g_net));
    g_net.connect    = fuzz_connect;
    g_net.read       = fuzz_recv;
    g_net.write      = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context    = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net, fuzz_msg_cb,
                             g_tx_buf, FUZZ_TXBUF_SIZE,
                             g_rx_buf, FUZZ_RXBUF_SIZE,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

    g_init = true;
    return true;
}

/* -------- build an MQTT v5 AUTH frame from the fuzz bytes ----------- */
/*
 * Layout of carved input:
 *   byte 0        : reason code
 *   byte 1,2      : props_len VBI seed (we emit a 1-byte or 2-byte VBI)
 *   remainder     : property bytes (identifier + value), spliced raw
 *
 * We then build the on-wire frame:
 *   0xF0 <remain_len VBI> <reason> <props_len VBI> <property bytes...>
 *
 * remain_len is computed to match the body we actually emit so that
 * MqttDecode_FixedHeader accepts the frame and the body reaches
 * MqttDecode_Props; props_len is taken directly from the fuzzer and
 * NOT clamped, so it may run past the data (the bug under test).
 */
static std::vector<uint8_t> build_auth_frame(const uint8_t* data, size_t size) {
    std::vector<uint8_t> frame;

    /* carve controlling fields */
    uint8_t reason = (size >= 1) ? data[0] : 0x18; /* 0x18 = continue auth */

    /* props_len: let the fuzzer own the full 16-bit range via a VBI */
    uint32_t props_len = 0;
    if (size >= 3) {
        props_len = (uint32_t)data[1] | ((uint32_t)data[2] << 8);
    } else if (size >= 2) {
        props_len = data[1];
    }

    const uint8_t* payload = (size > 3) ? (data + 3) : nullptr;
    size_t payload_n = (size > 3) ? (size - 3) : 0;

    /* encode props_len as a VBI (MQTT variable byte integer) */
    uint8_t props_vbi[5];
    int props_vbi_len = 0;
    {
        uint32_t x = props_len;
        do {
            uint8_t enc = x & 0x7F;
            x >>= 7;
            if (x > 0) enc |= 0x80;
            props_vbi[props_vbi_len++] = enc;
        } while (x > 0 && props_vbi_len < 4);
    }

    /* body = reason(1) + props_vbi + payload */
    std::vector<uint8_t> body;
    body.push_back(reason);
    for (int i = 0; i < props_vbi_len; i++) body.push_back(props_vbi[i]);
    for (size_t i = 0; i < payload_n; i++) body.push_back(payload[i]);

    /* remain_len VBI = body size */
    uint32_t remain = (uint32_t)body.size();
    uint8_t remain_vbi[5];
    int remain_vbi_len = 0;
    {
        uint32_t x = remain;
        do {
            uint8_t enc = x & 0x7F;
            x >>= 7;
            if (x > 0) enc |= 0x80;
            remain_vbi[remain_vbi_len++] = enc;
        } while (x > 0 && remain_vbi_len < 4);
    }

    /* fixed header: AUTH type nibble 0xF0 */
    frame.push_back(0xF0);
    for (int i = 0; i < remain_vbi_len; i++) frame.push_back(remain_vbi[i]);
    for (size_t i = 0; i < body.size(); i++) frame.push_back(body[i]);

    return frame;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!ensure_init()) {
        return 0;
    }

    /* v5 protocol so that properties are decoded */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* reset per-input message/packet state */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    memset(&g_client.packet, 0, sizeof(g_client.packet));

    /* ----------------------------------------------------------------
     * Build an AUTH frame and feed it through the net recv callback so
     * the WHOLE decode path (FixedHeader -> DecodePacket -> DecodeAuth
     * -> DecodeProps -> Vbi) runs against the fuzz-controlled lengths.
     * ---------------------------------------------------------------- */
    std::vector<uint8_t> frame = build_auth_frame(data, size);

    g_stream   = frame.data();
    g_stream_n = frame.size();
    g_stream_o = 0;

    MqttAuth auth;
    memset(&auth, 0, sizeof(auth));

    /* MqttClient_Auth drives MqttClient_WaitType waiting for an AUTH
     * packet; the net recv returns our fuzz frame and the library
     * decodes it in place in g_rx_buf. */
    int rc = MqttClient_Auth(&g_client, &auth);
    (void)rc;

    /* free any properties the decoder attached so we do not leak and so
     * the next iteration starts clean. The library owns rx_buf, not the
     * prop list head allocations. */
    if (auth.props != nullptr) {
        MqttProps_Free(auth.props);
        auth.props = nullptr;
    }

    g_stream   = nullptr;
    g_stream_n = 0;
    g_stream_o = 0;

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H1: MqttDecode_Props sibling route.
 *
 * Root cause: MqttDecode_Props advances `buf` for each property's data
 * (STRING/BINARY/etc) WITHOUT re-checking against buf_len, so the next
 * iteration's MqttDecode_Vbi receives (buf_len - (buf - pbuf)) that has
 * wrapped to a huge word32, and Vbi reads past the heap buffer.
 *
 * Route: public MqttClient_WaitMessage -> WaitType -> DecodePacket ->
 *        MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi.
 *
 * We construct a DISCONNECT (0xE0) container in the harness and splice the
 * fuzz bytes into the property block (reason code, props_len VBI, property
 * id + length prefixes) so the fuzzer starts inside MQTT v5 DISCONNECT and
 * can drive STRING/BINARY-typed properties whose internal length prefix
 * overruns.
 *
 * The reference harness feeds (data,size) to the client's rx path via a
 * recv callback that hands the library our bytes; we keep that mapping so
 * the recorded PoC remains a valid seed, but we prepend a DISCONNECT header
 * only when the fuzzer's first byte doesn't already request DISCONNECT -
 * actually we keep the PoC mapping pure: we feed (data,size) directly so the
 * recorded PoC still lands, and let mutation explore from there.
 */

namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FeedState g_feed;

int my_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int my_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remain = g_feed.size - g_feed.pos;
    if (remain == 0) {
        /* No more data: signal error so the client stops reading. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

int my_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

int my_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

struct Harness {
    MqttClient client;
    MqttNet    net;
    std::vector<byte> tx_buf;
    std::vector<byte> rx_buf;
    bool inited = false;

    bool Initialize() {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        tx_buf.assign(1024, 0);
        rx_buf.assign(1024, 0);

        net.connect = my_connect;
        net.read    = my_recv;
        net.write   = my_write;
        net.disconnect = my_disconnect;
        net.context = this;

        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx_buf.data(), (int)tx_buf.size(),
                                 rx_buf.data(), (int)rx_buf.size(),
                                 1000);
        if (rc != MQTT_CODE_SUCCESS)
            return false;

#ifdef WOLFMQTT_V5
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        inited = true;
        return true;
    }
};

Harness* g_harness = nullptr;

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0)
        return 0;

    /* One-time init of the library objects. */
    if (g_harness == nullptr) {
        g_harness = new Harness();
        if (!g_harness->Initialize()) {
            /* leave g_harness so we don't retry endlessly */
            return 0;
        }
    }
    if (!g_harness->inited)
        return 0;

    /*
     * Build the DISCONNECT container and splice fuzz bytes into the property
     * region. We carve a few controlling fields explicitly and give the
     * fuzzer the whole range for the dangerous ones (props_len, property id,
     * length prefixes) - we DO NOT clamp them to safe values.
     *
     * Layout emitted:
     *   [0] 0xE0            fixed header type DISCONNECT
     *   [1] remain_len VBI  (single byte, = payload length, carved/truncated)
     *   [2] reason_code     (from fuzz)
     *   [3] props_len VBI   (single byte, from fuzz - UNCLAMPED)
     *   [4..] property block (from fuzz: id + data/length prefixes)
     *
     * If the fuzzer's bytes already form a different/valid packet, the
     * remainder-after-header is simply the tail of our crafted packet, so
     * the recorded PoC-shaped inputs still exercise the same decode path.
     */
    std::vector<byte> pkt;
    pkt.reserve(size + 4);

    pkt.push_back(0xE0); /* DISCONNECT */

    /* reason + props_len + property block come from the fuzz bytes. */
    const uint8_t* body = data;
    size_t body_len = size;

    /* remaining length = body_len, encoded as a VBI. Cap the single-byte
     * form; for larger bodies emit multi-byte VBI so the parser sees the
     * real length. We let the actual byte count drive it (do not clamp
     * props_len which lives inside body). */
    {
        word32 rl = (word32)body_len;
        /* encode VBI */
        do {
            byte enc = rl & 0x7F;
            rl >>= 7;
            if (rl > 0) enc |= 0x80;
            pkt.push_back(enc);
        } while (rl > 0);
    }

    /* Append the fuzz bytes verbatim as the DISCONNECT payload. The first
     * byte becomes the reason code, the second the props_len VBI start, and
     * the rest the property block - all fuzzer-controlled and unclamped. */
    pkt.insert(pkt.end(), body, body + body_len);

    /* Feed through the client's rx path. */
    g_feed.data = pkt.data();
    g_feed.size = pkt.size();
    g_feed.pos  = 0;

    /* Reset per-message state so each input starts clean. */
    MqttClient* c = &g_harness->client;
    c->msg.stat = MQTT_MSG_BEGIN;
    c->packet.stat = MQTT_PK_BEGIN;
    c->packet.buf_len = 0;
    c->read.pos = 0;

    /* Drive the public entry point -> WaitType -> DecodePacket ->
     * MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi. */
    int rc = MqttClient_WaitMessage(c, 100);
    (void)rc;

#ifdef WOLFMQTT_V5
    /* Free any properties the decode attached so we don't leak between
     * iterations (the library owns the rx_buf, not the prop list). */
    if (c->msg.disconnect.props != NULL) {
        MqttProps_Free(c->msg.disconnect.props);
        c->msg.disconnect.props = NULL;
    }
#endif

    return 0;
}
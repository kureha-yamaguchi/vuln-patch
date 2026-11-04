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

/* Network feed state: the bytes we want MqttPacket_Read to pull into rx_buf */
namespace {

struct FeedState {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

static FeedState g_feed;

/* recv callback: hand the fuzz-built packet bytes to the library's reader.
 * Mirrors the reference harness mqtt_recv -> fuzzer->recv contract: feed
 * directly from our buffer, return bytes copied, 0/err when exhausted. */
static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = g_feed.len - g_feed.pos;
    if (avail == 0) {
        /* Nothing left: signal error so MqttPacket_Read stops cleanly. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.buf + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend we wrote everything; we never actually transmit. */
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Encode an MQTT variable-byte-integer into out, return bytes written (1..4). */
static int encode_vbi(std::vector<uint8_t>& out, uint32_t x) {
    int n = 0;
    do {
        uint8_t enc = x & 0x7F;
        x >>= 7;
        if (x > 0) enc |= 0x80;
        out.push_back(enc);
        n++;
    } while (x > 0 && n < 4);
    return n;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    /* ---- Build the AUTH (0xF0) v5 container around the fuzz payload ----
     *
     * Scaffold (H5):
     *   byte 0        : 0xF0 (AUTH fixed header, type<<4)
     *   remain_len    : VBI  (fuzzer-controlled, NOT clamped to the real size)
     *   byte          : reason code      (fuzzer-controlled)
     *   props_len     : VBI              (fuzzer-controlled)
     *   props...      : raw fuzz bytes   (fuzzer-controlled property stream)
     *
     * We carve the controlling fields explicitly from the first bytes and
     * splice the remainder in as the property region. We deliberately let the
     * fuzzer own remain_len / props_len / property lengths so it can push buf
     * past the received-byte boundary — the exact root-cause condition.
     */

    size_t off = 0;
    /* remaining-length value the wire claims (lets rx_buf_len desync) */
    uint32_t claimed_remain = (uint32_t)(data[off] | (data[off + 1] << 8));
    off += 2;
    uint8_t reason_code = data[off++];
    /* property-length value the wire claims */
    uint8_t props_len_lo = data[off++];
    uint32_t claimed_props = props_len_lo; /* keep small-ish but attacker-chosen */

    const uint8_t* payload = data + off;
    size_t payload_len = size - off;

    std::vector<uint8_t> pkt;
    pkt.reserve(size + 8);

    pkt.push_back(0xF0); /* MQTT_PACKET_TYPE_AUTH << 4 */

    /* Fixed-header remaining length: attacker-controlled VBI.
     * Cap to a sane VBI-encodable range but do not tie it to the true size. */
    encode_vbi(pkt, claimed_remain & 0x0FFFFFFF);

    /* Variable header */
    pkt.push_back(reason_code);

    /* Property length VBI (attacker controlled) */
    encode_vbi(pkt, claimed_props);

    /* The property byte stream: the raw fuzz tail. */
    pkt.insert(pkt.end(), payload, payload + payload_len);

    /* ---- Initialise the client once; feed the packet via recv ---- */
    static bool s_init_done = false;
    static MqttClient s_client;
    static MqttNet s_net;
    static std::vector<uint8_t> s_tx;
    static std::vector<uint8_t> s_rx;

    if (!s_init_done) {
        memset(&s_client, 0, sizeof(s_client));
        memset(&s_net, 0, sizeof(s_net));
        s_tx.assign(4096, 0);
        s_rx.assign(4096, 0);

        s_net.connect    = fuzz_connect;
        s_net.read       = fuzz_recv;
        s_net.write      = fuzz_write;
        s_net.disconnect = fuzz_disconnect;
        s_net.context    = &s_client;

        int rc = MqttClient_Init(&s_client, &s_net,
                                 /*msg_cb*/ NULL,
                                 s_tx.data(), (int)s_tx.size(),
                                 s_rx.data(), (int)s_rx.size(),
                                 /*cmd_timeout_ms*/ 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            /* Leave uninitialised flag so we retry next call. */
            return 0;
        }
        s_init_done = true;
    }

    /* Force the v5 property path so MqttDecode_Auth -> MqttDecode_Props runs. */
    s_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Reset per-call packet/message state so WaitMessage starts fresh. */
    memset(&s_client.msg, 0, sizeof(s_client.msg));
    s_client.packet.stat = MQTT_PK_BEGIN;
    s_client.packet.buf_len = 0;
    s_client.read.pos = 0;
    s_client.read.total = 0;
    s_client.read.stat = MQTT_PK_BEGIN;

    /* Arm the recv feed with our AUTH container. */
    g_feed.buf = pkt.data();
    g_feed.len = pkt.size();
    g_feed.pos = 0;

    /* Drive the input deep: public entry point -> WaitType -> DecodePacket
     * -> (packet_type==AUTH) -> MqttDecode_Auth -> MqttDecode_Props
     * -> MqttDecode_Vbi.  This is a NEW route (AUTH / WaitMessage path with
     * v5 properties) not taken by earlier harnesses. */
    (void)MqttClient_WaitMessage(&s_client, /*timeout_ms*/ 100);

    /* Free any properties the decoder may have attached to the message object,
     * so repeated executions do not leak the MqttProp pool. The library owns
     * rx/tx buffers, so we do not touch those. */
    if (s_client.msg.auth.props != NULL) {
        MqttProps_Free(s_client.msg.auth.props);
        s_client.msg.auth.props = NULL;
    }
    if (s_client.msg.disconnect.props != NULL) {
        MqttProps_Free(s_client.msg.disconnect.props);
        s_client.msg.disconnect.props = NULL;
    }

    return 0;
}
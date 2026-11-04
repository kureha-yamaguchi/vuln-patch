#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/*
 * H1: MqttDecode_Props sibling probe via DISCONNECT (type 0xE0).
 *
 * Route into the touched region:
 *   MqttClient_WaitMessage -> MqttClient_WaitMessage_ex -> MqttClient_WaitType
 *     -> MqttClient_DecodePacket -> MqttDecode_Disconnect -> MqttDecode_Props
 *       -> MqttDecode_Vbi / MqttDecode_String / MqttDecode_Num
 *
 * We build a v5 DISCONNECT container (fixed magic 0xE0, reason code,
 * props_len VBI) and splice fuzz-owned bytes into the property block:
 * the property identifier VBI and whatever length-prefixed STRING/BINARY
 * data follows.  Those are the fields that drive Props' running buffer
 * position past the real end, so the next in-loop MqttDecode_Vbi sees a
 * wrapped buf_len.
 *
 * The container is fed to the client through the mqtt_recv callback,
 * which copies our crafted buffer into client->rx_buf.
 */

/* ---- recv feed state -------------------------------------------------- */

namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FeedState g_feed = { nullptr, 0, 0 };

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remaining = (g_feed.pos < g_feed.size) ? (g_feed.size - g_feed.pos) : 0;
    if (remaining == 0) {
        /* No more bytes to deliver; signal error to stop the read loop. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining)
        n = remaining;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len;
}

static int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- persistent library objects (initialized once) -------------------- */

struct Harness {
    MqttClient client;
    MqttNet    net;
    std::vector<byte> tx_buf;
    std::vector<byte> rx_buf;
    bool ready = false;

    bool Init() {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        tx_buf.assign(1024, 0);
        rx_buf.assign(1024, 0);

        net.connect = fuzz_connect;
        net.read    = fuzz_recv;
        net.write   = fuzz_write;
        net.disconnect = fuzz_disconnect;
        net.context = nullptr;

        int rc = MqttClient_Init(&client, &net, nullptr,
                                 tx_buf.data(), (int)tx_buf.size(),
                                 rx_buf.data(), (int)rx_buf.size(),
                                 1000);
        if (rc != MQTT_CODE_SUCCESS)
            return false;

#ifdef WOLFMQTT_V5
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        ready = true;
        return true;
    }
};

Harness* g_harness = nullptr;

Harness* GetHarness() {
    if (g_harness == nullptr) {
        g_harness = new Harness();
        if (!g_harness->Init()) {
            /* keep the object; mark not ready */
        }
    }
    return g_harness;
}

/* Append a VBI-encoded value to a byte vector. */
static void append_vbi(std::vector<byte>& v, word32 x) {
    do {
        byte enc = x & 0x7F;
        x >>= 7;
        if (x > 0)
            enc |= 0x80;
        v.push_back(enc);
    } while (x > 0);
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    Harness* h = GetHarness();
    if (h == nullptr || !h->ready)
        return 0;

    /*
     * Carve controlling fields from the fuzz bytes:
     *   data[0] -> reason code
     *   data[1] -> declared props_len (fuzzer owns this; may exceed remaining)
     *   data[2..] -> property block bytes (identifier VBI + length-prefixed data)
     *
     * We build the DISCONNECT container ourselves so the library starts
     * inside the v5 DISCONNECT dialect; the remaining-length byte(s) are
     * derived from the actual payload length so the fixed header parses,
     * while props_len is left fuzzer-controlled so it can wrap the
     * buffer-remaining math in MqttDecode_Props.
     */

    byte reason_code = data[0];
    word32 declared_props_len = (word32)data[1];

    const uint8_t* prop_src = data + 2;
    size_t prop_src_len = size - 2;

    /* Build the variable header + payload (everything after fixed header). */
    std::vector<byte> payload;
    payload.reserve(prop_src_len + 16);

    /* reason code */
    payload.push_back(reason_code);

    /* props_len VBI (fuzzer-controlled value) */
    append_vbi(payload, declared_props_len);

    /* property block: fuzzer owns the identifier VBI and the
       length-prefixed STRING/BINARY data that follows it */
    for (size_t i = 0; i < prop_src_len; ++i)
        payload.push_back(prop_src[i]);

    /* Assemble the full packet: fixed header (type + remaining-length VBI)
       followed by the payload. */
    std::vector<byte> packet;
    packet.reserve(payload.size() + 8);

    /* DISCONNECT type/flags byte */
    packet.push_back((byte)(MQTT_PACKET_TYPE_DISCONNECT << 4));

    /* remaining length = size of payload */
    append_vbi(packet, (word32)payload.size());

    /* splice payload */
    packet.insert(packet.end(), payload.begin(), payload.end());

    /* Feed through the recv callback. */
    g_feed.data = packet.data();
    g_feed.size = packet.size();
    g_feed.pos  = 0;

    /* Reset client message/packet state so the wait starts fresh. */
    memset(&h->client.msg, 0, sizeof(h->client.msg));
    h->client.packet.stat = MQTT_PK_BEGIN;
    h->client.packet.buf_len = 0;
    h->client.read.pos = 0;
    h->client.read.len = 0;
#ifdef WOLFMQTT_V5
    h->client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the public entry point into the touched region. */
    int rc = MqttClient_WaitMessage(&h->client, 1000);
    (void)rc;

    /* Free any properties that may have been allocated during decode. */
#ifdef WOLFMQTT_V5
    if (h->client.msg.disconnect.props != nullptr) {
        MqttProps_Free(h->client.msg.disconnect.props);
        h->client.msg.disconnect.props = nullptr;
    }
#endif

    return 0;
}
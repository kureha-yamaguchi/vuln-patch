#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H2: MqttDecode_ConnectAck (v5 CONNACK during the connect handshake).
 *
 * Route: MqttClient_Connect -> MqttClient_WaitType -> MqttClient_DecodePacket
 *        -> MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi.
 *
 * The client is set to protocol_level 5 so that CONNACK property decoding runs.
 * The network recv callback feeds the fuzzer-controlled bytes as the server's
 * reply. We build a CONNACK container (0x20 fixed-header) in the harness and
 * splice the fuzz bytes into the fields that matter (remaining-length VBI,
 * ack-flags, reason code, props-len VBI, property body). The 2-byte string /
 * binary length prefixes inside the property body are left fully to the fuzzer,
 * so an oversized STRING/BINARY advance walks buf past rx_buf and defeats the
 * bound check in MqttDecode_Vbi exactly as the DISCONNECT PoC did.
 */

/* ------------------------------------------------------------------ */
/* Per-input feed state used by the recv callback.                    */
/* ------------------------------------------------------------------ */
struct FeedState {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

static FeedState g_feed;

static int fuzz_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remaining = (g_feed.pos < g_feed.len) ? (g_feed.len - g_feed.pos) : 0;
    if (remaining == 0) {
        /* No more data: report an error so the client stops reading. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;
    memcpy(buf, g_feed.buf + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int fuzz_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend we wrote everything; we never actually transmit. */
    return buf_len;
}

static int fuzz_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* One-time library / client initialization.                         */
/* ------------------------------------------------------------------ */
#define RX_BUF_SZ 1024
#define TX_BUF_SZ 1024

static bool          g_inited = false;
static MqttClient    g_client;
static MqttNet       g_net;
static byte          g_rx_buf[RX_BUF_SZ];
static byte          g_tx_buf[TX_BUF_SZ];

static bool init_once(void)
{
    if (g_inited) return true;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = fuzz_connect_cb;
    g_net.read       = fuzz_recv_cb;
    g_net.write      = fuzz_write_cb;
    g_net.disconnect = fuzz_disconnect_cb;
    g_net.context    = NULL;

    int rc = MqttClient_Init(&g_client, &g_net, NULL,
                             g_tx_buf, TX_BUF_SZ,
                             g_rx_buf, RX_BUF_SZ,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

    g_inited = true;
    return true;
}

/* ------------------------------------------------------------------ */
/* Build a v5 CONNACK packet from fuzz bytes.                         */
/* ------------------------------------------------------------------ */
/*
 * Layout we construct into `out`:
 *   [0]  0x20                       fixed header type (CONNACK)
 *   [1]  remaining-length VBI       (encoded from the body we build)
 *   body:
 *        ack flags byte
 *        reason code byte
 *        props-len VBI + property body   (all fuzzer-controlled)
 *
 * The props-len VBI and the property body bytes come straight from the
 * fuzz input so the fuzzer owns the string/binary length prefixes that
 * drive the buf overrun inside MqttDecode_Props.
 */
static size_t encode_vbi(byte* out, word32 x)
{
    size_t i = 0;
    do {
        byte enc = x & 0x7F;
        x >>= 7;
        if (x > 0) enc |= 0x80;
        out[i++] = enc;
    } while (x > 0 && i < 4);
    return i;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (!init_once()) return 0;
    if (size < 2) return 0;

    /*
     * Carve a leading control byte that decides whether we let the client
     * assemble the fixed header itself (direct raw stream) or whether we
     * wrap the fuzz bytes in a CONNACK container. Giving the fuzzer both
     * modes opens the CONNACK route while still letting it reach the Vbi
     * bound logic through a raw stream it fully controls.
     */
    uint8_t mode = data[0];
    const uint8_t* body = data + 1;
    size_t body_len = size - 1;

    std::vector<uint8_t> packet;

    if ((mode & 1) == 0) {
        /*
         * Mode A: hand-build a CONNACK container. The whole `body` becomes
         * the CONNACK variable header + props. We prepend the 0x20 type and
         * a correct remaining-length VBI so the fixed-header parse succeeds
         * and execution dives into MqttDecode_ConnectAck -> MqttDecode_Props.
         */
        packet.push_back(0x20); /* CONNACK */
        byte vbi[4];
        size_t vbi_len = encode_vbi(vbi, (word32)body_len);
        packet.insert(packet.end(), vbi, vbi + vbi_len);
        packet.insert(packet.end(), body, body + body_len);
    } else {
        /*
         * Mode B: feed the raw fuzz stream verbatim (same bytes-to-API
         * mapping as the reference harness / PoC). This preserves the
         * recorded DISCONNECT PoC as a valid seed and lets mutations drive
         * any packet type through the fixed-header / props decoders.
         */
        packet.insert(packet.end(), data, data + size);
    }

    /* Point the recv callback at our assembled stream. */
    g_feed.buf = packet.data();
    g_feed.len = packet.size();
    g_feed.pos = 0;

    /* Force protocol level 5 so CONNACK/ACK property decoding runs. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Reset per-use packet/message state so each input starts clean. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    memset(&g_client.packet, 0, sizeof(g_client.packet));

    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session  = 1;
    connect.client_id      = "f";
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /*
     * MqttClient_Connect writes the CONNECT then waits for the CONNACK,
     * which our recv callback supplies from the fuzz stream. This is the
     * direct route into MqttDecode_ConnectAck -> MqttDecode_Props ->
     * MqttDecode_Vbi for the v5 handshake path (H2).
     */
    (void)MqttClient_Connect(&g_client, &connect);

    /* Free any properties the decoders attached to the connect-ack. */
    if (connect.ack.props != NULL) {
        MqttProps_Free(connect.ack.props);
        connect.ack.props = NULL;
    }

    return 0;
}
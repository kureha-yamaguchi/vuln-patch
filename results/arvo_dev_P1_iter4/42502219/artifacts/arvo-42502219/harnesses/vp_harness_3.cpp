#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H2: MqttDecode_ConnectAck sibling of the MqttDecode_Disconnect/Props/Vbi
 * heap-buffer-overflow.
 *
 * Route: MqttClient_Connect() with protocol_level = 5 drives
 * MqttClient_WaitType() -> MqttClient_DecodePacket(), which for a received
 * CONNACK (0x20) calls MqttDecode_ConnectAck(). With protocol_level >= 5 that
 * function decodes a property-length VBI followed by MqttDecode_Props over the
 * rest of the rx buffer. The same unchecked BINARY/STRING/STRING_PAIR body
 * advance can push buf past rx_buf, making (buf_len - (buf - pbuf)) wrap and
 * defeating the Vbi bound check -> read past the heap rx buffer.
 *
 * The harness emits the CONNACK container (0x20 + fuzz-controlled remaining
 * length, ack flags, reason code, props-len VBI and property bytes) and feeds
 * the whole thing to the library through the network recv callback, exactly the
 * way the reference harness feeds PoC bytes to the API (raw, no re-encoding).
 */

/* ------------------------------------------------------------------ */
/* Per-input feed state used by the recv callback                      */
/* ------------------------------------------------------------------ */
struct FeedState {
    const uint8_t* data;
    size_t         size;
    size_t         pos;
};

static FeedState g_feed;

/* Network callbacks -------------------------------------------------- */
static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;

    size_t remaining = (g_feed.pos < g_feed.size)
                       ? (g_feed.size - g_feed.pos) : 0;
    if (remaining == 0) {
        /* Nothing left to deliver: emulate a closed/errored socket so the
         * client stops waiting instead of spinning forever. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remaining)
        n = remaining;

    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded; we discard TX. */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* One-time library / client setup                                     */
/* ------------------------------------------------------------------ */
#define TX_BUF_SIZE 1024
#define RX_BUF_SIZE 1024

static bool          g_inited = false;
static MqttClient    g_client;
static MqttNet       g_net;
static byte          g_tx_buf[TX_BUF_SIZE];
static byte          g_rx_buf[RX_BUF_SIZE];

static int message_cb(MqttClient* client, MqttMessage* msg,
                      byte msg_new, byte msg_done)
{
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

static bool Initialize(void)
{
    memset(&g_net, 0, sizeof(g_net));
    g_net.connect    = fuzz_connect;
    g_net.read       = fuzz_recv;
    g_net.write      = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context    = NULL;

    int rc = MqttClient_Init(&g_client, &g_net, message_cb,
                             g_tx_buf, TX_BUF_SIZE,
                             g_rx_buf, RX_BUF_SIZE,
                             1000 /* cmd timeout */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

    return true;
}

/* ------------------------------------------------------------------ */
/* VBI encoder (max 4 bytes) for building the container                */
/* ------------------------------------------------------------------ */
static size_t encode_vbi(uint8_t* out, uint32_t x)
{
    size_t i = 0;
    do {
        uint8_t b = (uint8_t)(x & 0x7F);
        x >>= 7;
        if (x > 0)
            b |= 0x80;
        out[i++] = b;
    } while (x > 0 && i < 4);
    return i;
}

/* ------------------------------------------------------------------ */
/* libFuzzer entry                                                     */
/* ------------------------------------------------------------------ */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (!g_inited) {
        if (!Initialize())
            return 0;
        g_inited = true;
    }

    if (size < 2)
        return 0;

    /* ----------------------------------------------------------------
     * Build a v5 CONNACK container, splicing the fuzz bytes into the
     * property region so the fuzzer starts inside the right dialect.
     *
     * Layout we emit into the recv stream:
     *   [0x20] [remaining-length VBI] [ack flags] [reason code]
     *   [props-len VBI] [property bytes...]
     *
     * Everything after the fixed type byte is fuzz-controlled. We deliberately
     * do NOT clamp the props-len or the per-property lengths to valid ranges:
     * the whole point is to let an oversized BINARY/STRING body advance buf
     * past rx_buf.
     * ---------------------------------------------------------------- */

    /* Carve a props-len claim from the first bytes, then use the rest raw as
     * the property body. Give the fuzzer the full 16-bit range of props-len. */
    uint32_t props_len = (uint32_t)data[0] | ((uint32_t)data[1] << 8);

    const uint8_t* body     = data + 2;
    size_t         body_len = size - 2;

    /* Build the packet into a stack buffer, bounded by rx buffer size. */
    static uint8_t pkt[RX_BUF_SIZE];
    size_t off = 0;

    /* Variable-header part (everything after the fixed header's
     * remaining-length): ack flags + reason code + props-len VBI + body. */
    uint8_t varbuf[RX_BUF_SIZE];
    size_t  voff = 0;

    /* ack flags byte + reason code byte (fuzz-driven when available) */
    varbuf[voff++] = (body_len > 0) ? body[0] : 0x00;  /* SP flags */
    varbuf[voff++] = (body_len > 1) ? body[1] : 0x00;  /* reason code */

    /* props-len VBI (uncapped fuzz value) */
    voff += encode_vbi(&varbuf[voff], props_len & 0x0FFFFFFF);

    /* property body: the remaining fuzz bytes, copied raw */
    size_t prop_src_off = (body_len > 2) ? 2 : body_len;
    size_t prop_avail   = body_len - prop_src_off;
    size_t room         = sizeof(varbuf) - voff;
    size_t prop_copy    = (prop_avail < room) ? prop_avail : room;
    if (prop_copy > 0) {
        memcpy(&varbuf[voff], body + prop_src_off, prop_copy);
        voff += prop_copy;
    }

    uint32_t remain_len = (uint32_t)voff;

    /* Emit fixed header: type byte + remaining-length VBI */
    pkt[off++] = MQTT_PACKET_TYPE_CONNECT_ACK << 4;  /* 0x20 */
    off += encode_vbi(&pkt[off], remain_len);

    /* Emit variable header + payload */
    if (off + voff > sizeof(pkt))
        return 0;
    memcpy(&pkt[off], varbuf, voff);
    off += voff;

    /* ----------------------------------------------------------------
     * Arm the feed and drive the public API.
     * ---------------------------------------------------------------- */
    g_feed.data = pkt;
    g_feed.size = off;
    g_feed.pos  = 0;

    /* Reset the client's packet/message state machine so each input starts
     * fresh. MqttClient_Init already zeroed things; re-init is the clean way
     * to reset without poking private struct members. */
    MqttClient_Init(&g_client, &g_net, message_cb,
                    g_tx_buf, TX_BUF_SIZE,
                    g_rx_buf, RX_BUF_SIZE, 1000);

    /* Set protocol level 5 so CONNACK property decoding is taken. */
#ifdef WOLFMQTT_V5
    MqttClient_SetPropertyCallback(&g_client, NULL, NULL);
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Build a minimal connect request; the connect handshake makes the client
     * wait for a CONNACK, which our recv callback delivers from pkt[]. */
    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 10;
    connect.clean_session  = 1;
    connect.client_id      = "fuzz";
#ifdef WOLFMQTT_V5
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* This performs encode-connect (write callback discards it) then waits for
     * CONNACK -> MqttClient_WaitType -> MqttClient_DecodePacket ->
     * MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi. */
    (void)MqttClient_Connect(&g_client, &connect);

    return 0;
}
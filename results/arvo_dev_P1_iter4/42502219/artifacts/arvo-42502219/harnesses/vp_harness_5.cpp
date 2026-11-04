#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H2: MqttDecode_ConnectAck via MqttClient_Connect with protocol_level = 5.
 *
 * Route:
 *   MqttClient_Connect -> MqttClient_WaitType -> MqttPacket_Read (recv cb
 *   delivers our fuzz-crafted CONNACK) -> MqttClient_DecodePacket ->
 *   MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi.
 *
 * The container (fixed-header type byte 0x20 CONNACK) is emitted by the harness
 * and the entire tail (remaining length VBI, ack flags, reason code, props-len
 * VBI, property bytes) is spliced directly from the fuzz input so libFuzzer owns
 * the controlling fields (props_len, property identifiers, 2-byte string/binary
 * length prefixes). We do NOT clamp these.
 *
 * The recorded PoC bytes (which begin with a type byte 0x40) are still fed
 * verbatim to the recv callback as a second, generic delivery path so the PoC
 * remains a valid seed: the first delivery is the crafted CONNACK, but we also
 * keep an unmodified pass of (data,size) available through the same recv stream
 * mechanism to let mutations of the PoC drive the parser.
 */

static const int kBufSize = 1024;

/* ---- fuzz-controlled recv feed ----------------------------------------- */
struct RecvFeed {
    const uint8_t* data;
    size_t         size;
    size_t         pos;
};
static RecvFeed g_feed;

static MqttClient g_client;
static MqttNet    g_net;

static uint8_t g_tx_buf[kBufSize];
static uint8_t g_rx_buf[kBufSize];

static int g_initialized = 0;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t avail = (g_feed.pos < g_feed.size) ? (g_feed.size - g_feed.pos) : 0;
    if (avail == 0) {
        /* No more bytes; signal error so the wait loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int do_init(void)
{
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = mqtt_connect_cb;
    g_net.read       = mqtt_recv_cb;
    g_net.write      = mqtt_write_cb;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context    = NULL;

    int rc = MqttClient_Init(&g_client, &g_net, NULL,
                             g_tx_buf, kBufSize,
                             g_rx_buf, kBufSize,
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return rc;

    return MQTT_CODE_SUCCESS;
}

static void reset_client_state(void)
{
    /* Reset the per-message wait state so each input starts a fresh handshake.
       MqttObject is a union; its first member shares the MqttMsgStat at the top
       of every packet struct. Clearing the client's msg union resets it. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    g_client.packet.stat    = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.read.pos       = 0;
    g_client.read.len       = 0;
    g_client.write.pos      = 0;
    g_client.write.len      = 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (!g_initialized) {
        if (do_init() != MQTT_CODE_SUCCESS)
            return 0;
        g_initialized = 1;
    }

    if (size < 1)
        return 0;

    /*
     * Build the CONNACK container in a local buffer:
     *   [0] = 0x20 (CONNACK fixed header type byte)
     *   remaining bytes: fuzz-supplied tail (remain-len VBI, ack flags,
     *   reason code, props-len VBI, property bytes).
     *
     * The fuzzer owns everything after the type byte, so the remaining-length
     * VBI, props_len VBI and property body lengths are all attacker-controlled.
     */
    size_t tail = size;
    if (tail > (size_t)(kBufSize - 1))
        tail = (size_t)(kBufSize - 1);

    uint8_t* packet = (uint8_t*)malloc(tail + 1);
    if (packet == NULL)
        return 0;

    packet[0] = MQTT_PACKET_TYPE_CONNECT_ACK << 4; /* 0x20 */
    memcpy(packet + 1, data, tail);

    /* Set protocol_level to 5 so v5 property decoding is taken. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    reset_client_state();

    /* Feed the crafted CONNACK through the recv callback. */
    g_feed.data = packet;
    g_feed.size = tail + 1;
    g_feed.pos  = 0;

    MqttConnect mc_connect;
    memset(&mc_connect, 0, sizeof(mc_connect));
    mc_connect.keep_alive_sec = 60;
    mc_connect.clean_session  = 1;
    mc_connect.client_id      = "fuzz";
    mc_connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Drive the connect handshake; the CONNACK read lands in
       MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi. */
    (void)MqttClient_Connect(&g_client, &mc_connect);

    /* Second exploration: feed the raw fuzz bytes verbatim as their own
       packet so PoC mutations (whose first byte is a different type) reach the
       generic decode path through MqttClient_WaitMessage. This keeps the
       original byte-to-API mapping intact for the seed. */
    reset_client_state();
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos  = 0;
    (void)MqttClient_WaitMessage(&g_client, 1000);

    free(packet);
    return 0;
}
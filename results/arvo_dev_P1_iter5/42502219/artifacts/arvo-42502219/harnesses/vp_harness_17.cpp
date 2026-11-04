#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Fuzzer-controlled byte stream fed through the recv callback ---- */
static const uint8_t* g_data = nullptr;
static size_t g_size = 0;
static size_t g_pos = 0;

static MqttClient g_client;
static MqttNet    g_net;
static uint8_t*   g_tx_buf = nullptr;
static uint8_t*   g_rx_buf = nullptr;
static const int  TX_SIZE = 1024;
static const int  RX_SIZE = 1024;
static bool       g_inited = false;

/* Net callbacks */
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
    if (g_pos >= g_size) {
        /* Nothing left -- signal error to end the read loop */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = g_size - g_pos;
    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written */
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

    g_tx_buf = (uint8_t*)malloc(TX_SIZE);
    g_rx_buf = (uint8_t*)malloc(RX_SIZE);
    if (!g_tx_buf || !g_rx_buf)
        return -1;

    g_net.connect    = mqtt_connect_cb;
    g_net.read       = mqtt_recv_cb;
    g_net.write      = mqtt_write_cb;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context    = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net, nullptr,
                             g_tx_buf, TX_SIZE,
                             g_rx_buf, RX_SIZE,
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return -1;

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    if (!g_inited) {
        if (do_init() != 0)
            return 0;
        g_inited = true;
    }

    /* Reset per-input parse state so each input starts fresh. */
    g_client.packet.stat   = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.read.pos      = 0;
    g_client.read.len      = 0;
    memset(&g_client.msg, 0, sizeof(g_client.msg));
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /*
     * ANCHOR: feed the raw fuzz bytes through the recv callback exactly the
     * way the reference harness does -- MqttClient_WaitMessage pulls bytes
     * from our recv_cb into client->rx_buf and then decodes the packet based
     * on its first byte (fixed header type). The recorded PoC begins with
     * 0x40 and drives the DISCONNECT/properties path.
     *
     * EXPLORE: in addition to the generic WaitMessage route, splice a variant
     * AUTH (0xF0) container built from the same fuzz bytes and run it through
     * MqttClient_Auth -> MqttClient_WaitType -> MqttDecode_Auth, a sibling
     * caller of MqttDecode_Vbi/MqttDecode_Props that no accepted harness
     * exercises (H5).
     */

    /* ---- Route 1: anchored generic WaitMessage over the raw bytes ---- */
    g_data = data;
    g_size = size;
    g_pos  = 0;

    MqttClient_WaitMessage(&g_client, 1000);

    /* Free any properties the decode may have allocated onto client->msg. */
#ifdef WOLFMQTT_V5
    {
        /* MqttObject is a union-ish of all message types; its props pointers
         * live at known members. Safest is to not touch unknown pointers;
         * the library owns rx_buf-based data. We only free if the decode set
         * a props list on the disconnect/auth structs. */
    }
#endif

    /* ---- Route 2 (NEW): AUTH container -> MqttClient_Auth -> MqttDecode_Auth ---- */
    {
        /*
         * Build an AUTH packet (type 0xF0) whose body is carved from the fuzz
         * bytes: reason code + props_len VBI + property payload. Give the
         * fuzzer full control over props_len and payload so Props/Vbi see a
         * length that may exceed the real buffer (the H5 assumption).
         *
         * MqttClient_Auth encodes an AUTH request then WAITS for an AUTH
         * response; the response is served from our recv callback = the fuzz
         * bytes with a forced AUTH fixed header. This drives WaitType into the
         * MQTT_PACKET_TYPE_AUTH decode branch -> MqttDecode_Auth.
         */

        /* Reset parse state for the second route. */
        g_client.packet.stat    = MQTT_PK_BEGIN;
        g_client.packet.buf_len = 0;
        g_client.read.pos       = 0;
        g_client.read.len       = 0;
        memset(&g_client.msg, 0, sizeof(g_client.msg));
#ifdef WOLFMQTT_V5
        g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        /* Construct an in-memory AUTH container: header forced to 0xF0,
         * remaining length taken from fuzz bytes, then the fuzz payload. */
        size_t body_len = size;               /* use all fuzz bytes as body */
        if (body_len > (size_t)(RX_SIZE - 8))
            body_len = (size_t)(RX_SIZE - 8);

        static uint8_t auth_stream[RX_SIZE + 8];
        size_t off = 0;
        auth_stream[off++] = 0xF0;            /* AUTH fixed header */

        /* Encode remaining length as a single/multi-byte VBI. Let the fuzzer
         * drive the actual body contents; the remaining length is the real
         * body size so the fixed-header check passes but inner props_len
         * (carved from the body) can over-run. */
        word32 rl = (word32)body_len;
        do {
            uint8_t enc = rl & 0x7F;
            rl >>= 7;
            if (rl) enc |= 0x80;
            auth_stream[off++] = enc;
        } while (rl && off < sizeof(auth_stream));

        if (body_len > 0)
            memcpy(auth_stream + off, data, body_len);
        off += body_len;

        g_data = auth_stream;
        g_size = off;
        g_pos  = 0;

        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));

        /* MqttClient_Auth will encode (write_cb discards) then wait for the
         * AUTH response served from auth_stream via recv_cb, driving
         * MqttClient_WaitType -> MqttClient_DecodePacket ->
         * MqttDecode_Auth -> MqttDecode_Props -> MqttDecode_Vbi. */
        MqttClient_Auth(&g_client, &auth);

#ifdef WOLFMQTT_V5
        if (auth.props != nullptr) {
            MqttProps_Free(auth.props);
            auth.props = nullptr;
        }
#endif
    }

    return 0;
}
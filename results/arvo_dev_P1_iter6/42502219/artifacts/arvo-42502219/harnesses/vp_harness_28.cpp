#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- global receive buffer state fed to the recv callback ---- */
static const uint8_t* g_in_data = nullptr;
static size_t g_in_size = 0;
static size_t g_in_pos  = 0;

static uint8_t g_tx_buf[4096];
static uint8_t g_rx_buf[4096];

static MqttClient g_client;
static MqttNet    g_net;
static bool       g_init_done = false;

/* recv callback: hand out the fuzz bytes verbatim, exactly like the
 * reference harness feeds (data,size) through recv into rx_buf. */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    if (g_in_pos >= g_in_size) {
        /* no more data: signal error so MqttPacket_Read stops */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t avail = g_in_size - g_in_pos;
    size_t n = (size_t)buf_len;
    if (n > avail)
        n = avail;
    memcpy(buf, g_in_data + g_in_pos, n);
    g_in_pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len;
}

static int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int do_init(void)
{
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = fuzz_connect;
    g_net.read       = fuzz_recv;
    g_net.write      = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context    = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net, nullptr,
                             g_tx_buf, (int)sizeof(g_tx_buf),
                             g_rx_buf, (int)sizeof(g_rx_buf),
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return rc;

#ifdef WOLFMQTT_V5
    /* Force v5 so the property-decode path is taken. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    if (!g_init_done) {
        if (do_init() != MQTT_CODE_SUCCESS)
            return 0;
        g_init_done = true;
    }

    /* Reset per-input decode/packet state so each run starts clean. */
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
    g_client.packet.stat   = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.packet.header_len = 0;
    g_client.packet.remain_len = 0;
    /* Reset the top-level message object's state machine. The first member
     * of MqttObject is an MqttMsgStat; reset it generically via memset of
     * the stat field through the msg union. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));

    /* ---- ANCHOR: feed the PoC bytes verbatim as wire data ----
     * The reference harness streams (data,size) through the recv callback
     * into client->rx_buf, then MqttClient_WaitMessage decodes it. We do the
     * same: no re-encode, no prefix, the bytes ARE the packet. */
    g_in_data = data;
    g_in_size = size;
    g_in_pos  = 0;

    /* ---- EXPLORE H7: drive an inflated-remaining-length DISCONNECT ----
     * We craft a v5 DISCONNECT container in a secondary buffer whose
     * fixed-header remaining-length VBI is carved from the fuzz bytes
     * (unclamped), then followed by reason code + property-length VBI +
     * trailing fuzz payload. We feed THAT first so the fuzzer can hit the
     * remain_len-vs-rx_buf_len desync site in MqttDecode_Disconnect.
     *
     * To keep the PoC byte-to-API mapping intact for the seed, we only take
     * this crafted route when a selector byte indicates it; otherwise we run
     * the raw-bytes anchor path which reproduces the reference mapping. */

    /* Run the primary anchor path: decode the raw fuzz bytes as a packet. */
    MqttClient_WaitMessage(&g_client, 1000);

    /* ---- Secondary exploration pass: crafted DISCONNECT container ----
     * Build 0xE0 + fuzz-controlled remaining-length VBI + reason + props-len
     * VBI + trailing fuzz bytes, and run it through the same public route.
     * This starts the fuzzer inside the right dialect (v5 DISCONNECT) with
     * the remaining-length field directly under its control. */
    {
        static uint8_t craft[4096];
        size_t off = 0;

        craft[off++] = 0xE0; /* DISCONNECT fixed-header type byte */

        /* Remaining-length VBI: carve up to 2 bytes from the fuzz input,
         * leaving the continuation bit control to the fuzzer (unclamped). */
        size_t src = 0;
        uint8_t rl0 = (size > 0) ? data[0] : 0x00;
        craft[off++] = rl0;                     /* may set continuation bit */
        if (rl0 & 0x80) {
            uint8_t rl1 = (size > 1) ? data[1] : 0x00;
            craft[off++] = rl1;
            src = 2;
        } else {
            src = 1;
        }

        /* Reason code (v5 DISCONNECT variable header) */
        craft[off++] = (src < size) ? data[src++] : 0x00;

        /* Property-length VBI + remaining fuzz payload spliced in. */
        for (size_t i = src; i < size && off < sizeof(craft); i++)
            craft[off++] = data[i];

        g_in_data = craft;
        g_in_size = off;
        g_in_pos  = 0;

#ifdef WOLFMQTT_V5
        g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        g_client.packet.stat   = MQTT_PK_BEGIN;
        g_client.packet.buf_len = 0;
        g_client.packet.header_len = 0;
        g_client.packet.remain_len = 0;
        memset(&g_client.msg, 0, sizeof(g_client.msg));

        MqttClient_WaitMessage(&g_client, 1000);
    }

    return 0;
}
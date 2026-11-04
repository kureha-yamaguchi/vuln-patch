#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Per-input feed buffer, consumed by the recv callback. */
static const uint8_t* g_feed = nullptr;
static size_t g_feed_len = 0;
static size_t g_feed_pos = 0;

static int fuzz_connect(void* context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == NULL || buf_len <= 0)
        return 0;
    size_t remaining = g_feed_len - g_feed_pos;
    if (remaining == 0) {
        /* No more bytes: signal that we cannot satisfy the read */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining)
        n = remaining;
    memcpy(buf, g_feed + g_feed_pos, n);
    g_feed_pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Swallow all writes */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Static library objects, initialized once. */
static bool          g_inited = false;
static MqttClient    g_client;
static MqttNet       g_net;
static byte*         g_tx_buf = nullptr;
static byte*         g_rx_buf = nullptr;
static const int     TX_SIZE = 1024;
static const int     RX_SIZE = 1024;   /* client->rx_buf sizing (H5 route) */

static bool Initialize(void)
{
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_tx_buf = (byte*)malloc(TX_SIZE);
    g_rx_buf = (byte*)malloc(RX_SIZE);
    if (g_tx_buf == nullptr || g_rx_buf == nullptr)
        return false;

    g_net.connect    = fuzz_connect;
    g_net.read       = fuzz_recv;
    g_net.write      = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context    = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net, NULL,
        g_tx_buf, TX_SIZE, g_rx_buf, RX_SIZE, 1000);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    /* Force the MQTT v5 property path so MqttDecode_Props is taken. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
        return 0;

    if (!g_inited) {
        if (!Initialize())
            return 0;
        g_inited = true;
    }

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /*
     * H5 route: drive the fuzz bytes as an MQTT v5 AUTH (0xF0) packet so
     * MqttClient_DecodePacket dispatches to MqttDecode_Auth -> MqttDecode_Props
     * -> MqttDecode_Vbi with the same wrap-prone buf_len arithmetic the PoC
     * exercises on the DISCONNECT path.
     *
     * The AUTH container:
     *   byte 0        : 0xF0  (AUTH fixed-header type byte)
     *   byte 1..      : remaining-length VBI  (fuzzer owned)
     *   reason code   : 1 byte                (fuzzer owned)
     *   prop-len VBI  : fuzzer owned
     *   props         : fuzzer owned
     *
     * We splice the fuzz bytes into the fields that matter: byte 0 is forced
     * to 0xF0, and the rest of (data,size) becomes the remaining-length +
     * reason + property-length + property payload verbatim. That gives the
     * fuzzer full control over the controlling VBI / length fields without
     * clamping them to safe values.
     *
     * To keep the recorded PoC a valid seed for the anchored DISCONNECT crash
     * as well, we ALSO feed the raw bytes unmodified on the second pass so the
     * library's own type-byte dispatch decides the branch. We do the AUTH
     * container first (the explored route), then the raw bytes (the anchor).
     */

    /* ---- Pass 1: explored H5 route — AUTH container ---- */
    {
        /* Build an AUTH packet: force type byte to 0xF0, keep the rest. */
        size_t clen = size;
        uint8_t* cont = (uint8_t*)malloc(clen);
        if (cont != nullptr) {
            memcpy(cont, data, clen);
            cont[0] = MQTT_PACKET_TYPE_AUTH << 4; /* 0xF0 fixed header */

            g_feed = cont;
            g_feed_len = clen;
            g_feed_pos = 0;

            /* Reset client receive/packet state between inputs via the
             * public WaitMessage entry (it resets its own state machine). */
            (void)MqttClient_WaitMessage(&g_client, 1000);

            free(cont);
            g_feed = nullptr;
        }
    }

    /* ---- Pass 2: anchor — feed the PoC bytes exactly as the reference
     * harness does (raw, no re-encoding, no length prefix) so the recorded
     * DISCONNECT PoC still reaches its crash site. ---- */
    {
        g_feed = data;
        g_feed_len = size;
        g_feed_pos = 0;

        (void)MqttClient_WaitMessage(&g_client, 1000);

        g_feed = nullptr;
    }

    return 0;
}
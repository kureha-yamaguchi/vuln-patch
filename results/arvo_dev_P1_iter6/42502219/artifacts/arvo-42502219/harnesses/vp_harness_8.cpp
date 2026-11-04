#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Per-input feed buffer for the fake network read ---- */
static const uint8_t* g_feed = nullptr;
static size_t g_feed_len = 0;
static size_t g_feed_pos = 0;

/* wolfMQTT client state (persisted across calls, re-initialized each input) */
static MqttClient g_client;
static MqttNet    g_net;
static byte*      g_tx_buf = nullptr;
static byte*      g_rx_buf = nullptr;
static const int  TX_SIZE = 1024;
static const int  RX_SIZE = 1024;
static bool       g_inited = false;

/* ---- Network callbacks ---- */
static int my_connect(void* context, const char* host, word16 port,
                      int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int my_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    if (g_feed == nullptr || g_feed_pos >= g_feed_len) {
        /* nothing more to give; signal "would block"/error */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t avail = g_feed_len - g_feed_pos;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed + g_feed_pos, n);
    g_feed_pos += n;
    return (int)n;
}

static int my_write(void* context, const byte* buf, int buf_len,
                    int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend we wrote everything */
    return buf_len;
}

static int my_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Message callback (needed for publish payload delivery) */
static int my_msg_cb(MqttClient* client, MqttMessage* msg,
                     byte msg_new, byte msg_done)
{
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

static bool init_once(void)
{
    if (g_inited)
        return true;

    g_tx_buf = (byte*)malloc(TX_SIZE);
    g_rx_buf = (byte*)malloc(RX_SIZE);
    if (g_tx_buf == nullptr || g_rx_buf == nullptr)
        return false;

    memset(&g_net, 0, sizeof(g_net));
    g_net.connect = my_connect;
    g_net.read = my_recv;
    g_net.write = my_write;
    g_net.disconnect = my_disconnect;
    g_net.context = nullptr;

    memset(&g_client, 0, sizeof(g_client));
    int rc = MqttClient_Init(&g_client, &g_net, my_msg_cb,
                             g_tx_buf, TX_SIZE,
                             g_rx_buf, RX_SIZE,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

    g_inited = true;
    return true;
}

/*
 * H4: MqttDecode_Publish root-cause probe.
 *
 * Build a MQTT v5 PUBLISH (type 0x30, QoS bits set for a packet id) container
 * in the harness, splice fuzz bytes into the fields that control the
 * over-read: 2-byte topic length, topic bytes, 2-byte packet id, the
 * property-length VBI and the property bytes. We leave those fields entirely
 * under fuzzer control (no clamping) so a topic length / property length /
 * BINARY-STRING length larger than the packet drives buf past rx_buf_len and
 * the next MqttDecode_Vbi over-reads.
 *
 * The PoC bytes still flow verbatim through the network read callback into
 * MqttClient_WaitMessage -> MqttClient_DecodePacket, matching the reference
 * harness's byte-to-API mapping (recv gets the raw bytes). On top of that we
 * additionally construct a v5 PUBLISH container so the fuzzer can enter the
 * PUBLISH branch directly.
 */

static void run_wait(const uint8_t* feed, size_t feed_len)
{
    g_feed = feed;
    g_feed_len = feed_len;
    g_feed_pos = 0;

    /* mark v5 so the property path is taken */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* reset per-message object state (public, zero-able) */
    memset(&g_client.msg, 0, sizeof(g_client.msg));

    /* reset packet read bookkeeping that is a plain struct */
    memset(&g_client.packet, 0, sizeof(g_client.packet));

    /* Drive the decode path; this is the anchored call. */
    (void)MqttClient_WaitMessage(&g_client, 1000);

    /* free any properties the decode may have attached, defensively */
    if (g_client.msg.publish.props != nullptr) {
        MqttProps_Free(g_client.msg.publish.props);
        g_client.msg.publish.props = nullptr;
    }

    g_feed = nullptr;
    g_feed_len = 0;
    g_feed_pos = 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (!init_once())
        return 0;

    if (size == 0)
        return 0;

    /* ---- Route 1: feed the raw bytes exactly as the reference harness ----
     * The recorded PoC and its mutations flow straight into recv() so
     * MqttClient_WaitMessage decodes whatever packet type the first byte
     * selects (the PoC's own path). This preserves the anchor mapping. */
    run_wait(data, size);

    /* ---- Route 2 (H4): build a v5 PUBLISH container from fuzz bytes ----
     * Layout we emit:
     *   [0] fixed header type/flags  = 0x32 (PUBLISH, QoS1 -> has packet id)
     *   [1..] remaining-length VBI   (carved from fuzz bytes)
     *   [2-byte topic length]        (carved, unclamped)
     *   [topic bytes]
     *   [2-byte packet id]
     *   [property-length VBI]        (carved, unclamped)
     *   [property bytes]
     * We splice fuzz-controlled bytes into every length field so the fuzzer
     * can push buf past rx_buf_len and trigger the wrapping Vbi over-read in
     * MqttDecode_Props reached via MqttDecode_Publish. */
    {
        /* Need at least a few control bytes */
        if (size >= 6) {
            byte pkt[RX_SIZE];
            size_t p = 0;

            /* fixed header type/flags: PUBLISH + QoS1 (bit1 set) so a packet
             * id is present and the v5 property path is reached */
            pkt[p++] = 0x32;

            /* remaining-length byte directly from fuzz bytes (single-byte VBI;
             * fuzzer owns it, no clamp other than fitting a byte) */
            pkt[p++] = data[0];

            /* 2-byte topic length taken verbatim from fuzz bytes */
            pkt[p++] = data[1];
            pkt[p++] = data[2];

            /* Fill the rest of the packet with the remaining fuzz bytes:
             * topic payload + packet id + property-length VBI + props all
             * come straight from the input so the fuzzer can desync buf. */
            size_t rem = size - 3;
            size_t cap = sizeof(pkt) - p;
            size_t n = (rem < cap) ? rem : cap;
            memcpy(pkt + p, data + 3, n);
            p += n;

            run_wait(pkt, p);
        }
    }

    return 0;
}
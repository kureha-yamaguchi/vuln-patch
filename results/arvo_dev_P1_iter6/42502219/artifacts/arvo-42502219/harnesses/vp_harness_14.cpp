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

/* ---- Fuzz input feeder: the recorded "packet" bytes the library should read ---- */
static const uint8_t* g_feed_buf = nullptr;
static size_t         g_feed_len = 0;
static size_t         g_feed_pos = 0;

/* net recv callback: hand the fuzz bytes to MqttPacket_Read as if from the wire */
static int fuzz_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;

    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    if (g_feed_pos >= g_feed_len) {
        /* Nothing left to feed; signal an error so the client stops waiting. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t avail = g_feed_len - g_feed_pos;
    size_t n = (size_t)buf_len;
    if (n > avail)
        n = avail;

    memcpy(buf, g_feed_buf + g_feed_pos, n);
    g_feed_pos += n;
    return (int)n;
}

static int fuzz_write(void *context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* Pretend we wrote everything; AUTH route may send a packet first. */
    return buf_len;
}

static int fuzz_connect(void *context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- Library-owned, persistent state (initialised once) ---- */
#define FUZZ_TX_SIZE 1024
#define FUZZ_RX_SIZE 1024

static bool      g_inited = false;
static MqttClient s_client;
static MqttNet    s_net;
static byte      *g_tx_buf = nullptr;
static byte      *g_rx_buf = nullptr;

static void ensure_init(void)
{
    if (g_inited)
        return;

    g_tx_buf = (byte*)malloc(FUZZ_TX_SIZE);
    g_rx_buf = (byte*)malloc(FUZZ_RX_SIZE);

    memset(&s_net, 0, sizeof(s_net));
    s_net.connect    = fuzz_connect;
    s_net.read       = fuzz_recv;
    s_net.write      = fuzz_write;
    s_net.disconnect = fuzz_disconnect;
    s_net.context    = nullptr;

    g_inited = true;
}

/*
 * H5: drive an MQTT v5 AUTH packet (type 0xF0) through the public API into
 * MqttClient_WaitMessage -> MqttClient_WaitType -> MqttClient_DecodePacket ->
 * MqttDecode_Auth -> MqttDecode_Props -> MqttDecode_Vbi.
 *
 * The fuzzer owns the reason code, property-length VBI and property bytes.
 * We build the AUTH container header in the harness (fixed-header type byte,
 * remaining-length VBI) and splice the fuzz bytes into the payload so the
 * library starts inside the v5 AUTH dialect; the raw PoC bytes still flow
 * through the same net-read path, keeping it a valid seed.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    ensure_init();

    if (size < 1)
        return 0;

    /* First byte selects how to route the input:
     *   - carve the controlling fields from the fuzz bytes;
     *   - when it is already a complete framed packet (as the PoC is), feed
     *     the raw bytes straight through so the recorded seed is honoured. */
    uint8_t mode = data[0];

    /* Build the buffer we feed to the net recv callback. */
    std::vector<uint8_t> feed;

    if ((mode & 1) == 0) {
        /* Mode A (anchor-compatible): feed the fuzz bytes verbatim as the
         * wire stream. The PoC's own framing (0x40 ... / 0xE0 ...) is parsed
         * directly by MqttPacket_Read + DecodePacket, exactly as the
         * reference harness delivers it. */
        feed.assign(data, data + size);
    }
    else {
        /* Mode B (H5 explore): wrap the remaining fuzz bytes as the payload
         * of an MQTT v5 AUTH packet.
         *
         *   [0] 0xF0                 fixed-header type byte (AUTH)
         *   [1] remaining-length VBI (fuzzer-controlled low byte, then real
         *                            payload length as a second source of
         *                            desync between remain_len and buf_len)
         *   [2] reason code          (fuzzer-controlled)
         *   [3] property-length VBI  (fuzzer-controlled)
         *   [.] property bytes       (fuzzer-controlled)
         */
        const uint8_t *p = data + 1;
        size_t n = size - 1;

        /* Carve a controlling remaining-length byte: give libFuzzer the full
         * range so remain_len can exceed the actual payload (H7-style desync)
         * or be smaller than it. */
        uint8_t rl_low = 0;
        if (n >= 1) {
            rl_low = p[0];
            p += 1;
            n -= 1;
        }

        feed.push_back(0xF0);          /* AUTH */
        feed.push_back(rl_low);        /* remaining length (single VBI byte) */

        /* Remaining bytes become reason code + property-length VBI + props. */
        feed.insert(feed.end(), p, p + n);
    }

    if (feed.empty())
        return 0;

    /* Re-initialise the client per input so previous state never leaks and
     * no library-owned buffers are double-freed. */
    int rc = MqttClient_Init(&s_client, &s_net, NULL,
                             g_tx_buf, FUZZ_TX_SIZE,
                             g_rx_buf, FUZZ_RX_SIZE,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return 0;

#ifdef WOLFMQTT_V5
    /* Force the v5 property path so MqttDecode_Auth / MqttDecode_Props run. */
    s_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Point the net recv feeder at our constructed stream. */
    g_feed_buf = feed.data();
    g_feed_len = feed.size();
    g_feed_pos = 0;

    /* Drive the decode: this walks MqttClient_WaitMessage ->
     * MqttClient_WaitType -> MqttPacket_Read (via fuzz_recv) ->
     * MqttClient_DecodePacket -> (AUTH) MqttDecode_Auth -> MqttDecode_Props. */
    MqttClient_WaitMessage(&s_client, 100 /* timeout_ms */);

    /* Free any properties the decode attached to the client's message union
     * so we don't leak between inputs. Guarded: MqttProps_Free tolerates NULL. */
#ifdef WOLFMQTT_V5
    if (s_client.msg.auth.props != NULL) {
        MqttProps_Free(s_client.msg.auth.props);
        s_client.msg.auth.props = NULL;
    }
    if (s_client.msg.disconnect.props != NULL) {
        MqttProps_Free(s_client.msg.disconnect.props);
        s_client.msg.disconnect.props = NULL;
    }
#endif

    g_feed_buf = nullptr;
    g_feed_len = 0;
    g_feed_pos = 0;

    return 0;
}
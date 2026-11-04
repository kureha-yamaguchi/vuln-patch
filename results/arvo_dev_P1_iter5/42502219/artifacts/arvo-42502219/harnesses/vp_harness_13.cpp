#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* Feed state for the recv callback: the whole (data,size) is the TCP stream. */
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
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t remaining = (g_feed_pos < g_feed_len) ? (g_feed_len - g_feed_pos) : 0;
    if (remaining == 0) {
        /* Nothing left; signal network end so the client stops waiting. */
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
    /* Pretend everything was written. */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Persistent library state, initialised once. */
static bool          g_inited = false;
static MqttClient    g_client;
static MqttNet       g_net;
static byte*         g_tx_buf = nullptr;
static byte*         g_rx_buf = nullptr;
static const int     TX_SIZE = 1024;
static const int     RX_SIZE = 1024;

static bool EnsureInit(void)
{
    if (g_inited)
        return true;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = fuzz_connect;
    g_net.read       = fuzz_recv;
    g_net.write      = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context    = nullptr;

    g_tx_buf = (byte*)malloc(TX_SIZE);
    g_rx_buf = (byte*)malloc(RX_SIZE);
    if (g_tx_buf == nullptr || g_rx_buf == nullptr)
        return false;

    int rc = MqttClient_Init(&g_client, &g_net, nullptr,
                             g_tx_buf, TX_SIZE,
                             g_rx_buf, RX_SIZE,
                             1000 /*cmd_timeout_ms*/);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    /* Select MQTT v5 so property-bearing packets are parsed. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_inited = true;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (data == nullptr || size == 0)
        return 0;

    if (!EnsureInit())
        return 0;

    /* ---- Route H5: drive the AUTH decode path explicitly. ---------------
     *
     * The crash root cause is that MqttDecode_Props / MqttDecode_Vbi trust a
     * props_len / remaining-buffer computation that can wrap to a huge
     * word32 when the properties length exceeds the real remaining bytes.
     *
     * MqttDecode_Auth parses a reason code then a properties block exactly
     * like MqttDecode_Disconnect (the PoC's site), so we want an AUTH packet
     * (fixed header type 0xF0) sitting in rx_buf.
     *
     * We feed the entire fuzz input to the recv callback verbatim (same
     * bytes->API mapping as the reference harness: MqttPacket_Read reads from
     * the network stream into rx_buf, no re-encoding). On the recorded PoC,
     * whose first byte is 0x40 (DISCONNECT-ish for the original target), the
     * generic WaitMessage dispatch still exercises the shared Props/Vbi
     * region; mutations toward a 0xF0 leading byte steer execution into
     * MqttDecode_Auth specifically.
     * -------------------------------------------------------------------- */

    /* Reset the client message/packet state for a fresh decode each call. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    memset(&g_client.packet, 0, sizeof(g_client.packet));
    g_client.read.pos = 0;
    g_client.read.total = 0;
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Point the recv feed at the raw fuzz bytes (verbatim, no prefix). */
    g_feed     = data;
    g_feed_len = size;
    g_feed_pos = 0;

    /* Generic wait: reads one packet from rx_buf and decodes it by type.
     * This reaches MqttClient_WaitType -> MqttClient_DecodePacket and, for a
     * 0xF0 leading byte, MqttDecode_Auth -> MqttDecode_Props -> MqttDecode_Vbi.
     */
    (void)MqttClient_WaitMessage(&g_client, 0 /*timeout_ms*/);

#ifdef WOLFMQTT_V5
    /* Also directly exercise the AUTH decoder on the same bytes, so the
     * AUTH-specific property/VBI math is driven even when the dispatcher
     * routed the packet elsewhere. This opens the H5 route explicitly. */
    {
        /* Build an AUTH container: force the leading byte to 0xF0 (AUTH),
         * splice the fuzzer-owned remaining-length / reason-code / props. */
        int blen = (int)((size < (size_t)RX_SIZE) ? size : (size_t)RX_SIZE);
        if (blen >= 2) {
            byte* abuf = (byte*)malloc((size_t)blen);
            if (abuf != nullptr) {
                memcpy(abuf, data, (size_t)blen);
                abuf[0] = (byte)0xF0; /* MQTT_PACKET_TYPE_AUTH << 4 */
                MqttAuth auth;
                memset(&auth, 0, sizeof(auth));
                (void)MqttDecode_Auth(abuf, blen, &auth);
#ifdef WOLFMQTT_V5
                if (auth.props != nullptr) {
                    MqttProps_Free(auth.props);
                }
#endif
                free(abuf);
            }
        }
    }
#endif

    return 0;
}
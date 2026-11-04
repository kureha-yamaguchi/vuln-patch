#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* ---- global fake-network state ---- */
static bool g_inited = false;
static MqttClient g_client;
static MqttNet    g_net;

#define RX_BUF_SZ 1024
#define TX_BUF_SZ 1024
static byte g_rx_buf[RX_BUF_SZ];
static byte g_tx_buf[TX_BUF_SZ];

/* current input the recv callback serves */
static const uint8_t* g_feed    = nullptr;
static size_t         g_feed_sz = 0;
static size_t         g_feed_off = 0;

static int mqtt_connect_cb(void *context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    if (g_feed == nullptr || g_feed_off >= g_feed_sz) {
        /* no more bytes: signal error so the client stops waiting */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_feed_sz - g_feed_off;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_feed + g_feed_off, n);
    g_feed_off += n;
    return (int)n;
}

static int mqtt_write_cb(void *context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}

static int mqtt_disconnect_cb(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static void init_once(void)
{
    if (g_inited)
        return;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = mqtt_connect_cb;
    g_net.read       = mqtt_recv_cb;
    g_net.write      = mqtt_write_cb;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context    = nullptr;

    MqttClient_Init(&g_client, &g_net, NULL,
                    g_tx_buf, TX_BUF_SZ,
                    g_rx_buf, RX_BUF_SZ,
                    1000);

#ifdef WOLFMQTT_V5
    /* Make sure the v5 property-decoding path is taken */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_inited = true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();

    if (size == 0)
        return 0;

    /* Reset the per-input decode/message state so WaitMessage starts clean.
       Zero the MqttObject msg and the packet bookkeeping; do NOT free
       anything the library owns (static buffers).  */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    memset(&g_client.packet, 0, sizeof(g_client.packet));

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---------------------------------------------------------------
     * ANCHOR: feed the raw fuzz bytes to the client exactly as the
     * reference harness does (whole buffer, no prefix, no re-encode).
     * MqttClient_WaitMessage -> WaitType -> MqttPacket_Read reads these
     * bytes into rx_buf via the recv callback, then DecodePacket routes
     * on the leading packet-type byte.
     *
     * The PoC starts 0x40 (PUBLISH-family) and already reaches the
     * property over-read; mutations toward 0x30 (PUBLISH) exercise
     * H4: MqttDecode_Publish -> MqttDecode_Props -> MqttDecode_Vbi.
     * -------------------------------------------------------------- */
    g_feed     = data;
    g_feed_sz  = size;
    g_feed_off = 0;

    (void)MqttClient_WaitMessage(&g_client, 1000);

    /* EXPLORE: drive the SAME bytes a second time through a fresh
     * message state so a new leading-type byte (e.g. 0x30 PUBLISH with
     * QoS bits set) is routed to MqttDecode_Publish rather than the
     * PoC's own path.  Re-rewind the feed and clear state first. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    memset(&g_client.packet, 0, sizeof(g_client.packet));
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Build a PUBLISH-family container in a scratch buffer so the
     * fuzzer starts "inside" the 0x30 dialect:
     *   byte0: 0x30 | (fuzz-controlled QoS/flags)
     *   then the raw fuzz bytes as the remaining header + payload.
     * This splices the fixed-header type nibble while leaving the
     * fuzzer in control of remaining-length, topic length, packet id,
     * property length and the properties themselves.  */
    {
        static byte pub_buf[RX_BUF_SZ * 2];
        size_t body = size;
        if (body > sizeof(pub_buf) - 1)
            body = sizeof(pub_buf) - 1;

        /* Force PUBLISH type nibble (0x3x); keep low nibble from fuzz
         * byte 0 so QoS/dup/retain bits are fuzzer-controlled. */
        byte flags = (byte)(data[0] & 0x0F);
        pub_buf[0] = (byte)(0x30 | flags);
        memcpy(pub_buf + 1, data + (size > 1 ? 1 : 0),
               body > 1 ? body - 1 : 0);

        size_t pub_len = (body > 1 ? body : 1);

        g_feed     = pub_buf;
        g_feed_sz  = pub_len;
        g_feed_off = 0;

        (void)MqttClient_WaitMessage(&g_client, 1000);
    }

    /* Clear feed so stale pointers aren't reused across runs. */
    g_feed     = nullptr;
    g_feed_sz  = 0;
    g_feed_off = 0;

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* --- global state for the fake network layer --- */
static MqttClient g_client;
static MqttNet    g_net;

static const uint8_t* g_rx_data = nullptr;
static size_t         g_rx_size = 0;
static size_t         g_rx_pos  = 0;

static uint8_t* g_tx_buf = nullptr;
static uint8_t* g_rx_buf = nullptr;
static const int BUF_SZ  = 1024;

static bool g_inited = false;

/* feed the fuzzer-controlled bytes back as "received network data" */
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
    if (g_rx_pos >= g_rx_size) {
        /* no more data -- signal error so the reader stops */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_rx_size - g_rx_pos;
    size_t n = (size_t)buf_len;
    if (n > avail)
        n = avail;
    memcpy(buf, g_rx_data + g_rx_pos, n);
    g_rx_pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static bool do_init(void)
{
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net,    0, sizeof(g_net));

    g_tx_buf = (uint8_t*)malloc(BUF_SZ);
    g_rx_buf = (uint8_t*)malloc(BUF_SZ);
    if (!g_tx_buf || !g_rx_buf)
        return false;

    g_net.connect    = fuzz_connect;
    g_net.read       = fuzz_recv;
    g_net.write      = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context    = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net,
                             nullptr /* msg cb */,
                             g_tx_buf, BUF_SZ,
                             g_rx_buf, BUF_SZ,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    /* take the v5 property path */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (!g_inited) {
        if (!do_init())
            return 0;
        g_inited = true;
    }

    if (size < 2)
        return 0;

    /*
     * ANCHOR: feed (data, size) verbatim as the bytes returned by the
     * network recv callback, exactly as the reference harness's recv path
     * hands the PoC bytes to MqttPacket_Read -> MqttClient_DecodePacket.
     * The PoC's first byte 0x40 / 0xE0 selects the packet type; the
     * remaining-length VBI and property fields come straight from the
     * fuzz bytes, so MqttDecode_Disconnect / MqttDecode_Props see the
     * attacker-controlled, unchecked lengths (H7 root cause).
     */
    g_rx_data = data;
    g_rx_size = size;
    g_rx_pos  = 0;

    /* reset per-call client/network state the library owns */
    g_client.packet.buf_len = 0;
    g_client.packet.stat    = MQTT_PK_BEGIN;
    g_client.read.pos       = 0;
    g_client.read.len       = 0;

    /* MqttObject is a union; its first member begins with MqttMsgStat.
     * Zeroing it sets the stat to MQTT_MSG_BEGIN (0) so WaitType starts
     * at the read phase and parses our injected packet. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));

    /* Main anchored route: drive the injected packet through the full
     * public wait path -> WaitType -> DecodePacket -> MqttDecode_Disconnect
     * -> MqttDecode_Props -> MqttDecode_Vbi (the crash frame). */
    int rc = MqttClient_WaitMessage(&g_client, 1000);
    (void)rc;

    /* EXPLORE: re-drive the SAME bytes through sibling public entry
     * points that also funnel into MqttClient_WaitType ->
     * MqttClient_DecodePacket, exercising the v5 property path for other
     * packet types parsed from the same wire bytes. Each resets the rx
     * cursor and msg state first so the fuzzer-controlled packet is
     * re-parsed from the top. */

    /* H3-ish: CONNACK via Connect */
    {
        g_rx_pos = 0;
        g_client.packet.buf_len = 0;
        g_client.packet.stat    = MQTT_PK_BEGIN;
        g_client.read.pos       = 0;
        g_client.read.len       = 0;

        MqttConnect connect;
        memset(&connect, 0, sizeof(connect));
        connect.keep_alive_sec = 60;
        connect.client_id      = "f";
    #ifdef WOLFMQTT_V5
        connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    #endif
        int r2 = MqttClient_Connect(&g_client, &connect);
        (void)r2;
        if (connect.props)
            MqttProps_Free(connect.props);
    }

    /* H6: UNSUBACK via Unsubscribe */
    {
        g_rx_pos = 0;
        g_client.packet.buf_len = 0;
        g_client.packet.stat    = MQTT_PK_BEGIN;
        g_client.read.pos       = 0;
        g_client.read.len       = 0;

        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = "f";

        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));
        unsub.packet_id   = 1;
        unsub.topic_count = 1;
        unsub.topics      = &topic;

        int r3 = MqttClient_Unsubscribe(&g_client, &unsub);
        (void)r3;
        if (unsub.props)
            MqttProps_Free(unsub.props);
    }

    /* H1: PUBACK family via Ping (another WaitType route) */
    {
        g_rx_pos = 0;
        g_client.packet.buf_len = 0;
        g_client.packet.stat    = MQTT_PK_BEGIN;
        g_client.read.pos       = 0;
        g_client.read.len       = 0;

        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        int r4 = MqttClient_Ping_ex(&g_client, &ping);
        (void)r4;
    }

    return 0;
}
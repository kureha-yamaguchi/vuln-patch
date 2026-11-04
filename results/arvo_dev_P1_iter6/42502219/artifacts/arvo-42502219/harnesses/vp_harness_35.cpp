#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

/* ------------------------------------------------------------------ *
 * This harness anchors on the recorded DISCONNECT PoC (fed raw via the
 * fake recv, exactly as the reference harness does), and ALSO opens a
 * new route into the MQTT-SN sibling decoder (SN_Client_* public API ->
 * SN_Client_WaitType -> SN_Client_HandlePacket), which the v5 property
 * fix almost certainly did not touch (H8).
 * ------------------------------------------------------------------ */

namespace {

struct FuzzFeed {
    const uint8_t* data;
    size_t         size;
    size_t         off;
};

/* The fake network: hands library bytes straight from the fuzz input,
 * exactly as the reference harness's recv() does (no re-encoding). */
static FuzzFeed g_feed;

static int fake_connect(void* ctx, const char* host, word16 port, int t) {
    (void)ctx; (void)host; (void)port; (void)t;
    return MQTT_CODE_SUCCESS;
}

static int fake_recv(void* ctx, byte* buf, int buf_len, int t) {
    (void)ctx; (void)t;
    if (buf_len <= 0) return 0;
    size_t avail = g_feed.size - g_feed.off;
    if (avail == 0) {
        /* No more bytes: return error so the wait loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.off, n);
    g_feed.off += n;
    return (int)n;
}

static int fake_write(void* ctx, const byte* buf, int buf_len, int t) {
    (void)ctx; (void)buf; (void)t;
    /* Pretend we sent everything. */
    return buf_len;
}

static int fake_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* Persistent library state, initialised once. */
static bool      g_inited = false;
static MqttClient g_client;
static MqttNet    g_net;
static std::vector<byte> g_tx_buf;
static std::vector<byte> g_rx_buf;

static bool init_once(void) {
    if (g_inited) return true;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_tx_buf.assign(1024, 0);
    g_rx_buf.assign(1024, 0);

    g_net.connect    = fake_connect;
    g_net.read       = fake_recv;
    g_net.write      = fake_write;
    g_net.disconnect = fake_disconnect;
    g_net.context    = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net,
                             nullptr, /* msg cb */
                             g_tx_buf.data(), (int)g_tx_buf.size(),
                             g_rx_buf.data(), (int)g_rx_buf.size(),
                             1000 /* cmd timeout */);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property path (the crash path) is taken. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_inited = true;
    return true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;
    if (!init_once()) return 0;

    /* One control byte up front selects the route; the REMAINDER is the
     * wire payload fed to the fake recv exactly like the reference
     * harness (raw bytes, no length prefix, no re-encoding). We keep the
     * PoC usable: when control byte == PoC's first byte region is reached
     * via the plain WaitMessage path, the DISCONNECT crash reproduces. */

    /* To keep the recorded PoC a valid seed, we also try the whole input
     * unchanged through the v5 WaitMessage path (the anchor) regardless
     * of the SN exploration. */

    /* --------- Exploration route: MQTT-SN (H8) --------- */
    /* Build a small SN frame container from the fuzz bytes so the SN wait
     * loop sees SN_MSG_TYPE_* framing: 1-byte length, 1-byte msg type,
     * then body. The fuzzer owns length and body. We only run this when
     * SN entry points are available in this build. */
#if defined(WOLFMQTT_SN)
    {
        /* Feed the raw fuzz bytes; SN decoder reads length byte + type. */
        g_feed.data = data;
        g_feed.size = size;
        g_feed.off  = 0;

        /* Reset packet state so the SN wait loop starts fresh. */
        g_client.packet.stat   = MQTT_PK_BEGIN;
        g_client.packet.buf_len = 0;
        g_client.msg.stat.stat = (MqttMsgStat)MQTT_MSG_BEGIN;

        /* SN_Client_WaitType is internal; reach it through a public SN
         * entry point. SN_Client_SearchGW drives SN_Client_WaitType which
         * dispatches to SN_Client_HandlePacket for whatever msg type the
         * fuzzed length/type bytes select. */
        SN_SearchGw search;
        memset(&search, 0, sizeof(search));
        (void)SN_Client_SearchGW(&g_client, &search);
    }
#endif

    /* --------- Anchor route: v5 DISCONNECT property over-read --------- */
    /* Feed the *entire* fuzz input (the recorded PoC unchanged) to the
     * fake recv and let MqttClient_WaitMessage decode it. This is the
     * path that reaches MqttClient_WaitType -> MqttClient_DecodePacket ->
     * MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi. */
    {
        g_feed.data = data;
        g_feed.size = size;
        g_feed.off  = 0;

        /* Reset packet / message state so a full read happens. */
        g_client.packet.stat    = MQTT_PK_BEGIN;
        g_client.packet.buf_len = 0;
        g_client.msg.stat.stat  = (MqttMsgStat)MQTT_MSG_BEGIN;

        (void)MqttClient_WaitMessage(&g_client, 1000);

        /* Clean up any properties the decoder allocated on client->msg so
         * repeated executions don't leak across runs. */
#ifdef WOLFMQTT_V5
        if (g_client.msg.disconnect.props != NULL) {
            MqttProps_Free(g_client.msg.disconnect.props);
            g_client.msg.disconnect.props = NULL;
        }
#endif
    }

    return 0;
}
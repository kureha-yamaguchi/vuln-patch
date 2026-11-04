#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Global state used by the recv callback ---- */
static const uint8_t* g_data = nullptr;
static size_t g_size = 0;
static size_t g_pos = 0;

/* recv callback: feed fuzz bytes into the client's rx buffer, exactly like
 * the reference harness's mqtt_recv -> fuzzer->recv does. */
static int my_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) return 0;
    if (g_pos >= g_size) {
        /* nothing left: signal error so the read loop terminates */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_size - g_pos;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return (int)n;
}

static int my_write(void *context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* pretend we wrote everything */
    return buf_len;
}

static int my_connect(void *context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int my_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- Persistent library objects, initialised once ---- */
static bool g_init = false;
static MqttClient g_client;
static MqttNet g_net;
static byte* g_tx_buf = nullptr;
static byte* g_rx_buf = nullptr;

#define RX_BUF_SZ 1024
#define TX_BUF_SZ 1024

static bool Initialize(void)
{
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_tx_buf = (byte*)malloc(TX_BUF_SZ);
    g_rx_buf = (byte*)malloc(RX_BUF_SZ);
    if (!g_tx_buf || !g_rx_buf) return false;

    g_net.connect = my_connect;
    g_net.read = my_recv;
    g_net.write = my_write;
    g_net.disconnect = my_disconnect;
    g_net.context = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net, NULL,
                             g_tx_buf, TX_BUF_SZ,
                             g_rx_buf, RX_BUF_SZ,
                             1000);
    if (rc != MQTT_CODE_SUCCESS) return false;

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init) {
        if (!Initialize()) {
            return 0;
        }
        g_init = true;
    }

    if (size == 0) return 0;

    /* Reset per-input parse state.
     * Keep the exact byte-to-API mapping of the reference harness: the whole
     * (data,size) buffer is fed to the recv callback, which the library reads
     * into client->rx_buf and then decodes. No prefix is consumed, no
     * re-encoding happens. */

    /* ---- NEW ROUTE: drive the SAME bytes through MqttClient_Auth ----
     * MqttClient_Auth -> MqttClient_WaitType -> DecodePacket(AUTH)
     *                 -> MqttDecode_Auth -> MqttDecode_Vbi/MqttDecode_Props.
     * This exercises the AUTH sibling (H5) with the fuzzed property block.
     * We reset the message-stat so WaitType starts clean, then let the recv
     * callback feed the fuzz bytes. */
    {
        g_data = data;
        g_size = size;
        g_pos = 0;

        /* Reset client packet/read state so each run starts fresh. */
        g_client.packet.stat = MQTT_PK_BEGIN;
        memset(&g_client.read, 0, sizeof(g_client.read));
        memset(&g_client.packet_ret, 0, sizeof(g_client.packet_ret));

        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));

        /* MqttObject-style status reset: the first member of MqttAuth is a
         * MqttMsgStat (all packet objects start with it). Reset via memset
         * above is sufficient (MQTT_MSG_BEGIN == 0). */

        (void)MqttClient_Auth(&g_client, &auth);

#ifdef WOLFMQTT_V5
        if (auth.props != NULL) {
            MqttProps_Free(auth.props);
            auth.props = NULL;
        }
#endif
    }

    /* ---- ANCHOR: drive the SAME bytes through MqttClient_WaitMessage ----
     * This reproduces the recorded PoC path:
     * WaitMessage -> WaitMessage_ex -> WaitType -> DecodePacket
     *             -> (DISCONNECT) MqttDecode_Disconnect
     *             -> MqttDecode_Props -> MqttDecode_Vbi.
     * The recv callback replays the fuzz bytes from the start again. */
    {
        g_data = data;
        g_size = size;
        g_pos = 0;

        /* Reset state so WaitMessage re-reads from the beginning. */
        g_client.packet.stat = MQTT_PK_BEGIN;
        memset(&g_client.read, 0, sizeof(g_client.read));
        memset(&g_client.msg, 0, sizeof(g_client.msg));

        (void)MqttClient_WaitMessage(&g_client, 1000);

#ifdef WOLFMQTT_V5
        /* Free any properties the decode may have attached to the shared msg
         * object so we don't leak across runs. */
        if (g_client.msg.disconnect.props != NULL) {
            MqttProps_Free(g_client.msg.disconnect.props);
            g_client.msg.disconnect.props = NULL;
        }
        if (g_client.msg.auth.props != NULL) {
            MqttProps_Free(g_client.msg.auth.props);
            g_client.msg.auth.props = NULL;
        }
        if (g_client.msg.publish.props != NULL) {
            MqttProps_Free(g_client.msg.publish.props);
            g_client.msg.publish.props = NULL;
        }
        if (g_client.msg.connect_ack.props != NULL) {
            MqttProps_Free(g_client.msg.connect_ack.props);
            g_client.msg.connect_ack.props = NULL;
        }
#endif
    }

    return 0;
}
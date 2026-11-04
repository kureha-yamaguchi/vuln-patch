#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Feed state: the fuzz bytes become the network receive stream ---- */
static const uint8_t* g_data = nullptr;
static size_t g_size = 0;
static size_t g_pos  = 0;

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

    size_t remain = (g_pos < g_size) ? (g_size - g_pos) : 0;
    if (remain == 0) {
        /* No more bytes: signal an error so the read loop stops. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- One-time allocated state ---- */
#define FUZZ_RX_BUF_LEN 1024
#define FUZZ_TX_BUF_LEN 1024

static bool      g_init = false;
static MqttClient g_client;
static MqttNet    g_net;
static byte*      g_rx_buf = nullptr;
static byte*      g_tx_buf = nullptr;

static bool ensure_init(void)
{
    if (g_init) return true;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_rx_buf = (byte*)malloc(FUZZ_RX_BUF_LEN);
    g_tx_buf = (byte*)malloc(FUZZ_TX_BUF_LEN);
    if (g_rx_buf == nullptr || g_tx_buf == nullptr)
        return false;

    g_net.connect    = fuzz_connect;
    g_net.read       = fuzz_recv;
    g_net.write      = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context    = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net,
                             NULL, /* msg callback */
                             g_tx_buf, FUZZ_TX_BUF_LEN,
                             g_rx_buf, FUZZ_RX_BUF_LEN,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

    g_init = true;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0)
        return 0;

    if (!ensure_init())
        return 0;

    /* Point the recv callback at the raw fuzz bytes, exactly as the
     * reference harness streams the input into the client's rx path.
     * No prefix is consumed, no re-encoding: the PoC bytes reach
     * MqttPacket_Read -> MqttClient_DecodePacket -> MqttDecode_Disconnect
     * -> MqttDecode_Props -> MqttDecode_Vbi unchanged. */
    g_data = data;
    g_size = size;
    g_pos  = 0;

    /* MQTT v5 so the property-decode path (the root cause) is taken. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Reset per-message parse state so each input starts clean.
     * These are the publicly-declared members used by the client. */
    g_client.msg.disconnect.stat.read  = MQTT_MSG_BEGIN;
    g_client.msg.disconnect.stat.write = MQTT_MSG_BEGIN;
    g_client.packet.stat    = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.packet.header_len = 0;
    g_client.read.pos = 0;
    g_client.read.len = 0;
    g_client.write.pos = 0;
    g_client.write.len = 0;

    /* ANCHOR: drive the DISCONNECT (0xE0) packet with an inflated
     * remaining-length through the real public entry point. This reaches
     * MqttDecode_Disconnect and the wrap-prone buf_len arithmetic in
     * MqttDecode_Props / MqttDecode_Vbi (H7 route). */
    (void)MqttClient_WaitMessage(&g_client, 100);

    /* EXPLORE: the fuzzer's mutations of the DISCONNECT fixed-header
     * remaining-length VBI and property fields vary which values the
     * buf_len computation sees; replay the remaining stream a second
     * time to exercise re-entrant decode of any trailing packet the
     * first read did not consume (a distinct call into the region). */
    if (g_pos < g_size) {
        g_client.msg.disconnect.stat.read  = MQTT_MSG_BEGIN;
        g_client.msg.disconnect.stat.write = MQTT_MSG_BEGIN;
        g_client.packet.stat    = MQTT_PK_BEGIN;
        g_client.packet.buf_len = 0;
        g_client.packet.header_len = 0;
        g_client.read.pos = 0;
        g_client.read.len = 0;
        (void)MqttClient_WaitMessage(&g_client, 100);
    }

    /* Free any properties the decode may have allocated onto the msg
     * so repeated runs don't leak into the shared static client. */
    if (g_client.msg.disconnect.props != nullptr) {
        MqttProps_Free(g_client.msg.disconnect.props);
        g_client.msg.disconnect.props = nullptr;
    }

    return 0;
}
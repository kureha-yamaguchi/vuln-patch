#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- fuzz-driven network stream ---- */
static const uint8_t* g_stream = nullptr;
static size_t         g_stream_len = 0;
static size_t         g_stream_pos = 0;

static int fuzz_connect(void* ctx, const char* host, word16 port, int tmo) {
    (void)ctx; (void)host; (void)port; (void)tmo;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* ctx, byte* buf, int buf_len, int tmo) {
    (void)ctx; (void)tmo;
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;
    if (g_stream_pos >= g_stream_len)
        return MQTT_CODE_ERROR_TIMEOUT;

    size_t avail = g_stream_len - g_stream_pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_stream + g_stream_pos, n);
    g_stream_pos += n;
    return (int)n;
}

static int fuzz_write(void* ctx, const byte* buf, int buf_len, int tmo) {
    (void)ctx; (void)buf; (void)tmo;
    /* pretend everything is written */
    return buf_len;
}

static int fuzz_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* ---- one-time library/client state ---- */
static bool      g_init = false;
static MqttClient g_client;
static MqttNet    g_net;
static byte*      g_tx_buf = nullptr;
static byte*      g_rx_buf = nullptr;

#define RX_BUF_SZ 4096
#define TX_BUF_SZ 4096

static bool ensure_init(void) {
    if (g_init)
        return true;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_tx_buf = (byte*)malloc(TX_BUF_SZ);
    g_rx_buf = (byte*)malloc(RX_BUF_SZ);
    if (g_tx_buf == nullptr || g_rx_buf == nullptr)
        return false;

    g_net.connect    = fuzz_connect;
    g_net.read       = fuzz_recv;
    g_net.write      = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context    = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net, nullptr,
                             g_tx_buf, TX_BUF_SZ,
                             g_rx_buf, RX_BUF_SZ,
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

    g_init = true;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    if (!ensure_init())
        return 0;

    /* ---- Feed the fuzz bytes to the net recv stream (same mapping as the
     * reference harness: raw bytes become the incoming packet stream). ---- */
    g_stream     = data;
    g_stream_len = size;
    g_stream_pos = 0;

    /* Ensure v5 so property decoding (the root-cause region) runs. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* reset per-packet parse state so each input starts fresh */
    g_client.packet.stat    = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.read.pos       = 0;
    g_client.read.total     = 0;
    g_client.msg.stat.read  = MQTT_MSG_BEGIN;

    /* ---- NEW ROUTE (H5): drive MqttClient_Auth, which reaches
     * MqttClient_WaitType -> MqttClient_DecodePacket and therefore the same
     * property-decode region that MqttClient_WaitMessage reaches, but via the
     * AUTH entry point no accepted harness exercises. The AUTH call will
     * block waiting for the response packet, reading it from the fuzz stream
     * and decoding it (DISCONNECT/AUTH/CONNACK/PUBLISH etc.). ---- */
    MqttAuth auth;
    memset(&auth, 0, sizeof(auth));
    auth.stat.write = MQTT_MSG_BEGIN;
    auth.reason_code = MQTT_REASON_CONT_AUTH;
    auth.props = nullptr;

    int rc = MqttClient_Auth(&g_client, &auth);
    (void)rc;

    if (auth.props != nullptr) {
        MqttProps_Free(auth.props);
        auth.props = nullptr;
    }

    /* ---- EXPLORE further: also drive the generic wait path so mutations of
     * the PoC that shape other packet types (DISCONNECT, CONNACK, PUBLISH,
     * SUBACK, AUTH) flow through the full decode region. Reset stream/state so
     * this second drive sees the same bytes from the top. ---- */
    g_stream_pos            = 0;
    g_client.packet.stat    = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.read.pos       = 0;
    g_client.read.total     = 0;
    g_client.msg.stat.read  = MQTT_MSG_BEGIN;
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    g_client.msg.stat.read  = MQTT_MSG_BEGIN;

    rc = MqttClient_WaitMessage(&g_client, 1000);
    (void)rc;

    /* The library still owns client->msg and its props; do not free them. */
    return 0;
}
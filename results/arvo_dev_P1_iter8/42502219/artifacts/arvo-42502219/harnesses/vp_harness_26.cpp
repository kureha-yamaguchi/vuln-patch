#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* Feed-state for the recv callback: hands the fuzzer bytes to the library
 * in the same shape the reference harness does (raw bytes, no re-encoding). */
struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FeedState g_feed;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remain = (g_feed.off < g_feed.size) ? (g_feed.size - g_feed.off) : 0;
    if (remain == 0) {
        /* No more data: signal end-of-stream */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;
    memcpy(buf, g_feed.data + g_feed.off, n);
    g_feed.off += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb_dummy(MqttClient* client, MqttMessage* message,
                        byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

/* Persistent library objects (initialized once). */
static bool        g_inited = false;
static MqttClient  g_client;
static MqttNet     g_net;
static byte*       g_tx_buf = nullptr;
static byte*       g_rx_buf = nullptr;
static const int   TX_SIZE = 1024;
static const int   RX_SIZE = 1024;

static bool EnsureInit(void)
{
    if (g_inited)
        return true;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = mqtt_connect_cb;
    g_net.read       = mqtt_recv_cb;
    g_net.write      = mqtt_write_cb;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context    = nullptr;

    g_tx_buf = (byte*)malloc(TX_SIZE);
    g_rx_buf = (byte*)malloc(RX_SIZE);
    if (g_tx_buf == nullptr || g_rx_buf == nullptr)
        return false;

    int rc = MqttClient_Init(&g_client, &g_net, msg_cb_dummy,
                             g_tx_buf, TX_SIZE,
                             g_rx_buf, RX_SIZE,
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_inited = true;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0)
        return 0;

    if (!EnsureInit())
        return 0;

    /* Reset per-input state so each packet begins fresh. */
    g_feed.data = data;
    g_feed.size = size;
    g_feed.off  = 0;

    /* Reset the client's packet/read state machine back to BEGIN so the
     * next WaitMessage parses a brand new packet from recv().
     * packet.stat is of type MqttPkStat; 0 == MQTT_PK_BEGIN. */
    g_client.packet.stat = (MqttPkStat)0;
    g_client.packet.buf_len = 0;
    g_client.read.pos = 0;
    g_client.read.len = 0;
    memset(&g_client.msg, 0, sizeof(g_client.msg));

    try {
        /* Primary route (anchor): drive the raw PoC bytes through the
         * public blocking API exactly as the reference harness does. The
         * recv callback hands the fuzz bytes straight to MqttPacket_Read,
         * which feeds MqttClient_DecodePacket. A CONNACK (0x20) fixed header
         * dispatches to MqttDecode_ConnectAck -> MqttDecode_Props ->
         * MqttDecode_Vbi (H2); a DISCONNECT (0xE0) reproduces the original. */
        (void)MqttClient_WaitMessage(&g_client, 1000);
    } catch (...) {
        return 0;
    }

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- global state for the single client ---- */
static bool g_inited = false;
static MqttClient g_client;
static MqttNet    g_net;

#define RXBUF_SZ 1024
#define TXBUF_SZ 1024
static byte g_rx_buf[RXBUF_SZ];
static byte g_tx_buf[TXBUF_SZ];

/* ---- per-input feed buffer ---- */
static const uint8_t* g_data = nullptr;
static size_t         g_size = 0;
static size_t         g_pos  = 0;

/* recv callback: serve the fuzz input bytes to MqttPacket_Read,
 * exactly as the reference harness feeds (data,size) through recv. */
static int mqtt_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;

    if (buf_len <= 0)
        return 0;

    size_t avail = (g_pos < g_size) ? (g_size - g_pos) : 0;
    if (avail == 0) {
        /* No more bytes: signal error so the read loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > avail)
        n = avail;

    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return (int)n;
}

static int mqtt_write(void *context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len;
}

static int mqtt_connect_cb(void *context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_disconnect_cb(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static bool init_client(void)
{
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = mqtt_connect_cb;
    g_net.read       = mqtt_recv;
    g_net.write      = mqtt_write;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context    = &g_client;

    int rc = MqttClient_Init(&g_client, &g_net, NULL,
        g_tx_buf, TXBUF_SZ,
        g_rx_buf, RXBUF_SZ,
        1000);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property-parsing path is taken (DISCONNECT, CONNACK,
     * PUBLISH-resp, AUTH, UNSUBACK all gate on protocol_level == 5). */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return 0;

    if (!g_inited) {
        if (!init_client())
            return 0;
        g_inited = true;
    }

    /* Reset per-input feed cursor; feed the raw bytes unmodified, exactly
     * like the reference harness drives its recv callback with (data,size). */
    g_data = data;
    g_size = size;
    g_pos  = 0;

    /* Reset client receive/packet state so each input starts fresh, but
     * keep protocol_level v5 so the property path is exercised. */
    g_client.packet.buf_len = 0;
    g_client.packet.stat    = MQTT_PK_BEGIN;
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    g_client.msg.disconnect.stat = MQTT_MSG_BEGIN;
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Anchor: drive the raw fuzz bytes through MqttPacket_Read ->
     * MqttClient_DecodePacket -> MqttDecode_* -> MqttDecode_Props ->
     * MqttDecode_Vbi. This is the exact route the PoC exercises. For a
     * 0xE0 DISCONNECT with an inflated remaining-length (H7), the buf_len
     * arithmetic in MqttDecode_Disconnect / MqttDecode_Props desyncs and
     * the next MqttDecode_Vbi over-reads client->rx_buf. */
    int rc = MqttClient_WaitMessage(&g_client, 1000);
    (void)rc;

#ifdef WOLFMQTT_V5
    /* Free any properties the decoder attached, so we don't leak/own
     * dangling buffers across inputs (library attaches them to msg). */
    if (g_client.msg.disconnect.props) {
        MqttProps_Free(g_client.msg.disconnect.props);
        g_client.msg.disconnect.props = NULL;
    }
    if (g_client.msg.connect_ack.props) {
        MqttProps_Free(g_client.msg.connect_ack.props);
        g_client.msg.connect_ack.props = NULL;
    }
    if (g_client.msg.publish_resp.props) {
        MqttProps_Free(g_client.msg.publish_resp.props);
        g_client.msg.publish_resp.props = NULL;
    }
    if (g_client.msg.publish.props) {
        MqttProps_Free(g_client.msg.publish.props);
        g_client.msg.publish.props = NULL;
    }
    if (g_client.msg.auth.props) {
        MqttProps_Free(g_client.msg.auth.props);
        g_client.msg.auth.props = NULL;
    }
#endif

    return 0;
}
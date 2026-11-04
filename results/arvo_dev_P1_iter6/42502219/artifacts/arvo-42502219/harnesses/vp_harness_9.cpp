#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- global fuzz-input feed for the recv callback ---- */
static const uint8_t* g_data = nullptr;
static size_t g_size = 0;
static size_t g_off = 0;

/* recv callback: hand the raw fuzz bytes to the library exactly as the
 * reference harness does (no length prefix, no re-encoding). The library
 * reads a fixed header first (MQTT_PACKET_HEADER_MIN_SIZE) then the
 * remaining length, calling recv() repeatedly; we just stream our bytes. */
static int mqtt_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;
    size_t avail = (g_off < g_size) ? (g_size - g_off) : 0;
    if (avail == 0)
        return MQTT_CODE_ERROR_NETWORK; /* no more data */
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_data + g_off, n);
    g_off += n;
    return (int)n;
}

static int mqtt_write(void *context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}

static int mqtt_connect(void *context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- persistent client state, initialised once ---- */
#define RXTX_SZ 1024
static bool g_init = false;
static MqttClient g_client;
static MqttNet    g_net;
static byte g_tx_buf[RXTX_SZ];
static byte g_rx_buf[RXTX_SZ];

static bool Initialize(void)
{
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = mqtt_connect;
    g_net.read       = mqtt_recv;
    g_net.write      = mqtt_write;
    g_net.disconnect = mqtt_disconnect;
    g_net.context    = &g_client;

    int rc = MqttClient_Init(&g_client, &g_net,
                             NULL /* msg_cb */,
                             g_tx_buf, (int)sizeof(g_tx_buf),
                             g_rx_buf, (int)sizeof(g_rx_buf),
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property-parsing path is taken. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    if (!g_init) {
        if (!Initialize())
            return 0;
        g_init = true;
    }

    /* Reset per-run streaming state. */
    g_data = data;
    g_size = size;
    g_off  = 0;

    /* Reset message/packet state so each input starts a fresh decode;
     * do NOT touch rx_buf ownership (library owns it). */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    memset(&g_client.packet, 0, sizeof(g_client.packet));
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ANCHOR: feed the raw fuzz bytes to the public wait API exactly as the
     * reference harness does. MqttClient_WaitMessage -> WaitMessage_ex ->
     * WaitType -> MqttPacket_Read (recv callback) -> DecodePacket, which
     * dispatches on the fixed-header type byte:
     *   0x30-family -> MqttDecode_Publish   (H4, this harness's target)
     *   0xE0        -> MqttDecode_Disconnect (the recorded PoC)
     *   0x40/0x50/..-> MqttDecode_PublishResp
     * all of which lead into MqttDecode_Props / MqttDecode_Vbi. The fuzzer's
     * mutations of the PoC's leading type/remaining-length/property bytes
     * steer us into the PUBLISH branch and the v5 property over-read. */
    (void)MqttClient_WaitMessage(&g_client, 100);

    /* Free any properties the decode may have attached to the message object,
     * so repeated runs don't leak. The library attaches props to the decoded
     * packet_obj (here client->msg's union members). Free defensively. */
#ifdef WOLFMQTT_V5
    if (g_client.msg.publish.props != NULL) {
        MqttProps_Free(g_client.msg.publish.props);
        g_client.msg.publish.props = NULL;
    }
    if (g_client.msg.disconnect.props != NULL) {
        MqttProps_Free(g_client.msg.disconnect.props);
        g_client.msg.disconnect.props = NULL;
    }
    if (g_client.msg.publish_resp.props != NULL) {
        MqttProps_Free(g_client.msg.publish_resp.props);
        g_client.msg.publish_resp.props = NULL;
    }
    if (g_client.msg.connect_ack.props != NULL) {
        MqttProps_Free(g_client.msg.connect_ack.props);
        g_client.msg.connect_ack.props = NULL;
    }
#endif

    return 0;
}
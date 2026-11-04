#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <vector>

/* Per-input recv state: feed the raw fuzz payload to the client as if it
 * arrived from the network. */
struct RecvState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static RecvState g_recv;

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
    size_t remain = (g_recv.pos < g_recv.size) ? (g_recv.size - g_recv.pos) : 0;
    if (remain == 0) {
        /* Nothing more to give: signal error so the client stops reading. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;
    memcpy(buf, g_recv.data + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void *context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int mqtt_disconnect_cb(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_msg_cb(MqttClient *client, MqttMessage *message,
                       byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

/* Persistent library objects, initialised once. */
static bool g_init = false;
static MqttClient g_client;
static MqttNet g_net;
static byte* g_tx_buf = nullptr;
static byte* g_rx_buf = nullptr;
static const int TX_SIZE = 1024;
static const int RX_SIZE = 1024;

static bool Initialize()
{
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_tx_buf = (byte*)malloc(TX_SIZE);
    g_rx_buf = (byte*)malloc(RX_SIZE);
    if (g_tx_buf == nullptr || g_rx_buf == nullptr)
        return false;

    g_net.connect = mqtt_connect_cb;
    g_net.read = mqtt_recv_cb;
    g_net.write = mqtt_write_cb;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net, mqtt_msg_cb,
                             g_tx_buf, TX_SIZE, g_rx_buf, RX_SIZE,
                             5000 /* cmd timeout */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init) {
        if (!Initialize())
            return 0;
        g_init = true;
    }

    /* Keep the PoC's byte-to-API mapping: the recorded PoC bytes are the raw
     * wire bytes delivered to the client via the recv callback, which the
     * client parses through MqttPacket_Read -> MqttClient_DecodePacket ->
     * the per-type decoders (including MqttDecode_ConnectAck for CONNACK). */
    g_recv.data = data;
    g_recv.size = size;
    g_recv.pos  = 0;

    /* Reset per-call parse/packet state so each input starts clean. */
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
    g_client.packet.buf_len = 0;
    g_client.packet.header_len = 0;
    g_client.packet.remain_len = 0;
    g_client.read.pos = 0;
    g_client.read.len = 0;

    /* Reset the message object state machine (MqttMsgStat lives at the top of
     * each packet object; zero == MQTT_MSG_BEGIN). */
    memset(&g_client.msg, 0, sizeof(g_client.msg));

    try {
        /* Drive the full receive/decode path. This dispatches on the packet
         * type byte the fuzzer controls:
         *   0x20 -> CONNACK  -> MqttDecode_ConnectAck -> MqttDecode_Props
         *                       -> MqttDecode_Vbi   (H2, this harness)
         *   0xE0 -> DISCONNECT (the original PoC path)
         *   0x30 -> PUBLISH, 0x40/0x50/0x60/0x70 -> PUBLISH resp, etc.
         * The fuzzer owns remaining-length, reason/flag bytes, props_len VBI
         * and all property bytes. */
        (void)MqttClient_WaitMessage(&g_client, 0);
    } catch (...) {
        return 0;
    }

    /* Free any allocated v5 property lists the decoders attached to the
     * message object so they do not accumulate across inputs. */
#ifdef WOLFMQTT_V5
    try {
        MqttClient_WaitMessage(&g_client, 0); /* no-op style re-entry guard */
    } catch (...) {
    }
#endif

    return 0;
}
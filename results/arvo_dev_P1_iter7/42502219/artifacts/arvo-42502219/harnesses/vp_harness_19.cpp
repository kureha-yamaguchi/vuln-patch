#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- global in-memory network stream fed to the recv callback ---- */
static const uint8_t* g_stream = nullptr;
static size_t         g_stream_len = 0;
static size_t         g_stream_pos = 0;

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
    size_t avail = (g_stream_pos < g_stream_len) ? (g_stream_len - g_stream_pos) : 0;
    if (avail == 0) {
        /* nothing left: signal a transport error so the client stops */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_stream + g_stream_pos, n);
    g_stream_pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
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

/* ---- persistent library state, initialised once ---- */
struct Harness {
    MqttClient client;
    MqttNet    net;
    byte       tx_buf[2048];
    byte       rx_buf[2048];
    bool       inited;
};

static Harness g_h;

static bool ensure_init(void)
{
    if (g_h.inited)
        return true;

    memset(&g_h.client, 0, sizeof(g_h.client));
    memset(&g_h.net, 0, sizeof(g_h.net));

    g_h.net.connect    = fuzz_connect;
    g_h.net.read       = fuzz_recv;
    g_h.net.write      = fuzz_write;
    g_h.net.disconnect = fuzz_disconnect;
    g_h.net.context    = &g_h;

    int rc = MqttClient_Init(&g_h.client, &g_h.net,
                             NULL,
                             g_h.tx_buf, (int)sizeof(g_h.tx_buf),
                             g_h.rx_buf, (int)sizeof(g_h.rx_buf),
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_h.inited = true;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    if (!ensure_init())
        return 0;

#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Feed the raw fuzz bytes to the recv callback as the network stream,
     * exactly mirroring the reference harness mapping (first byte = packet
     * type nibble; the PoC 0x40 etc. flow straight into MqttPacket_Read ->
     * MqttClient_DecodePacket -> MqttDecode_* over client->rx_buf). */
    g_stream     = data;
    g_stream_len = size;
    g_stream_pos = 0;

    /* Reset the message/packet decode state so each input starts fresh at
     * MQTT_MSG_BEGIN. client->msg is an MqttObject union whose first member
     * begins with the MqttMsgStat; clearing it resets the state machine. */
    memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));
    g_h.client.packet.stat    = MQTT_PK_BEGIN;
    g_h.client.packet.buf_len = 0;
    g_h.client.read.pos       = 0;
    g_h.client.read.len       = 0;

    /* Anchor: this drives the PoC bytes through
     * MqttClient_WaitMessage -> MqttClient_WaitType -> MqttClient_DecodePacket
     * -> MqttDecode_Publish / MqttDecode_Disconnect / ... -> MqttDecode_Props
     * -> MqttDecode_Vbi, the exact crash chain.  The packet type nibble in
     * the first byte selects which decoder runs, so fuzzer mutations explore
     * the PUBLISH (H3) path as well as the DISCONNECT path of the PoC. */
    MqttObject* msg = &g_h.client.msg;
    int rc = MqttClient_WaitMessage_ex(&g_h.client, msg, 1000);
    (void)rc;

    /* Free only property lists that the library may have attached during the
     * decode, and only after a *successful* decode.  Determine which union
     * member is live from the decoded packet type to avoid interpreting
     * non-pointer data as a property-list head (the earlier SEGV cause).
     * On any error rc, no props were produced, so we free nothing. */
#ifdef WOLFMQTT_V5
    if (rc >= 0) {
        /* The decoded packet type is stored in the fixed header of rx_buf. */
        byte type_flags = g_h.rx_buf[0];
        int ptype = MQTT_PACKET_TYPE_GET(type_flags);

        switch (ptype) {
            case MQTT_PACKET_TYPE_PUBLISH:
                if (msg->publish.props) {
                    MqttProps_Free(msg->publish.props);
                    msg->publish.props = NULL;
                }
                break;
            case MQTT_PACKET_TYPE_DISCONNECT:
                if (msg->disconnect.props) {
                    MqttProps_Free(msg->disconnect.props);
                    msg->disconnect.props = NULL;
                }
                break;
            case MQTT_PACKET_TYPE_CONNECT_ACK:
                if (msg->connect_ack.props) {
                    MqttProps_Free(msg->connect_ack.props);
                    msg->connect_ack.props = NULL;
                }
                break;
            case MQTT_PACKET_TYPE_PUBLISH_ACK:
            case MQTT_PACKET_TYPE_PUBLISH_REC:
            case MQTT_PACKET_TYPE_PUBLISH_REL:
            case MQTT_PACKET_TYPE_PUBLISH_COMP:
                if (msg->publish_resp.props) {
                    MqttProps_Free(msg->publish_resp.props);
                    msg->publish_resp.props = NULL;
                }
                break;
            case MQTT_PACKET_TYPE_AUTH:
                if (msg->auth.props) {
                    MqttProps_Free(msg->auth.props);
                    msg->auth.props = NULL;
                }
                break;
            case MQTT_PACKET_TYPE_SUBSCRIBE_ACK:
                if (msg->subscribe_ack.props) {
                    MqttProps_Free(msg->subscribe_ack.props);
                    msg->subscribe_ack.props = NULL;
                }
                break;
            default:
                break;
        }
    }
#endif

    g_stream = nullptr;
    g_stream_len = 0;
    g_stream_pos = 0;

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

#ifndef MAX_BUFFER_SIZE
#define MAX_BUFFER_SIZE 4096
#endif

namespace {

struct Harness {
    MqttClient client;
    MqttNet    net;
    byte       tx_buf[MAX_BUFFER_SIZE];
    byte       rx_buf[MAX_BUFFER_SIZE];

    const uint8_t* stream;
    size_t         stream_len;
    size_t         stream_pos;

    bool inited;
};

static Harness g_h;

/* net callbacks ---------------------------------------------------------- */

static int net_connect(void* context, const char* host, word16 port,
                       int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int net_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    Harness* h = &g_h;
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t remaining = (h->stream_pos < h->stream_len)
                           ? (h->stream_len - h->stream_pos)
                           : 0;
    if (remaining == 0) {
        /* no more data -> signal error so the read loop terminates */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;
    memcpy(buf, h->stream + h->stream_pos, n);
    h->stream_pos += n;
    return (int)n;
}

static int net_write(void* context, const byte* buf, int buf_len,
                     int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}

static int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* message callback - library may invoke this for PUBLISH payloads */
static int message_cb(MqttClient* client, MqttMessage* msg,
                      byte msg_new, byte msg_done) {
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

static bool EnsureInit() {
    if (g_h.inited)
        return true;

    memset(&g_h.client, 0, sizeof(g_h.client));
    memset(&g_h.net, 0, sizeof(g_h.net));

    g_h.net.connect    = net_connect;
    g_h.net.read       = net_recv;
    g_h.net.write      = net_write;
    g_h.net.disconnect = net_disconnect;
    g_h.net.context    = &g_h;

    int rc = MqttClient_Init(&g_h.client, &g_h.net, message_cb,
                             g_h.tx_buf, (int)sizeof(g_h.tx_buf),
                             g_h.rx_buf, (int)sizeof(g_h.rx_buf),
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

    g_h.inited = true;
    return true;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    if (!EnsureInit())
        return 0;

    /* H3: drive MQTT v5 so PUBLISH / DISCONNECT / etc. decode properties.
       protocol_level == 5 is what enables MqttDecode_Props. */
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Reset the parse/packet state so each invocation starts fresh.
       The fuzzed bytes are served verbatim by the recv callback, exactly
       like the reference harness: no re-encoding, no prefix consumed. */
    g_h.client.packet.stat     = MQTT_PK_BEGIN;
    g_h.client.packet.buf_len  = 0;
    g_h.client.packet.header_len = 0;
    g_h.client.packet.remain_len = 0;
    g_h.client.read.pos        = 0;
    g_h.client.read.len        = 0;

    /* Clear the message object so the top-level MqttMsgStat (first field of
       every member of the union) reads MQTT_MSG_BEGIN and no stale props
       pointer is carried over. */
    memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));

    /* Feed the raw fuzz bytes as the incoming network stream. */
    g_h.stream     = data;
    g_h.stream_len = size;
    g_h.stream_pos = 0;

    /* Route into the region: MqttClient_WaitMessage ->
       MqttClient_WaitMessage_ex -> MqttClient_WaitType ->
       MqttClient_DecodePacket -> MqttDecode_{Publish,Disconnect,...} ->
       MqttDecode_Props -> MqttDecode_Vbi.
       The packet type nibble from the fuzzed bytes selects which decoder
       runs; v5 PUBLISH (H3) decodes topic, packet id, props VBI, then
       properties over an unchecked length. */
    int rc = MqttClient_WaitMessage(&g_h.client, 100);
    (void)rc;

    /* Ownership note: the decode routines allocate MqttProp lists into the
       appropriate union member's ->props field. The library does not free
       them automatically here. We must free exactly the one that the
       decoded packet type populated, not every union member (which would
       alias non-pointer data and SEGV). We recover the decoded type from
       the fixed-header nibble actually present in the client rx buffer. */
    if (g_h.client.packet.buf_len >= 1) {
        byte tf = g_h.client.rx_buf[0];
        MqttPacketType pt = (MqttPacketType)MQTT_PACKET_TYPE_GET(tf);
        MqttProp* props = nullptr;
        switch (pt) {
            case MQTT_PACKET_TYPE_PUBLISH:
                props = g_h.client.msg.publish.props;
                g_h.client.msg.publish.props = nullptr;
                break;
            case MQTT_PACKET_TYPE_CONNECT_ACK:
                props = g_h.client.msg.connect_ack.props;
                g_h.client.msg.connect_ack.props = nullptr;
                break;
            case MQTT_PACKET_TYPE_PUBLISH_ACK:
            case MQTT_PACKET_TYPE_PUBLISH_REC:
            case MQTT_PACKET_TYPE_PUBLISH_REL:
            case MQTT_PACKET_TYPE_PUBLISH_COMP:
                props = g_h.client.msg.publish_resp.props;
                g_h.client.msg.publish_resp.props = nullptr;
                break;
            case MQTT_PACKET_TYPE_SUBSCRIBE_ACK:
                props = g_h.client.msg.subscribe_ack.props;
                g_h.client.msg.subscribe_ack.props = nullptr;
                break;
            case MQTT_PACKET_TYPE_DISCONNECT:
                props = g_h.client.msg.disconnect.props;
                g_h.client.msg.disconnect.props = nullptr;
                break;
            case MQTT_PACKET_TYPE_AUTH:
                props = g_h.client.msg.auth.props;
                g_h.client.msg.auth.props = nullptr;
                break;
            default:
                props = nullptr;
                break;
        }
        if (props != nullptr) {
            MqttProps_Free(props);
        }
    }

    return 0;
}
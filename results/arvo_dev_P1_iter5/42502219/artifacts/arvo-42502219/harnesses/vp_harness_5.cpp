#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------------------------------------------------------------------ *
 * H2: Drive MqttClient_WaitMessage -> WaitType -> DecodePacket ->
 *     MqttDecode_PublishResp -> MqttDecode_Props -> MqttDecode_Vbi
 *
 * We feed the fuzz bytes as the MQTT network stream that the client
 * reads from. The first byte is forced to a PUBLISH_ACK / REC / REL /
 * COMP fixed-header so DecodePacket takes the PublishResp branch; the
 * rest of the stream (remaining length VBI, packet id, reason code,
 * props_len VBI, and property bytes) is owned by the fuzzer.
 * ------------------------------------------------------------------ */

namespace {

struct FuzzStream {
    const uint8_t* data = nullptr;
    size_t         size = 0;
    size_t         pos  = 0;
};

FuzzStream g_stream;

/* Network callbacks for the MqttNet shim ------------------------------ */

int net_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int net_read(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_BAD_ARG;

    size_t remaining = (g_stream.pos < g_stream.size)
                           ? (g_stream.size - g_stream.pos)
                           : 0;
    if (remaining == 0) {
        /* No more data: signal error so the client stops waiting. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t want = (size_t)buf_len;
    size_t give = (want < remaining) ? want : remaining;
    memcpy(buf, g_stream.data + g_stream.pos, give);
    g_stream.pos += give;
    return (int)give;
}

int net_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend we wrote everything. */
    return buf_len;
}

int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Message callback -------------------------------------------------- */

int message_cb(MqttClient* client, MqttMessage* message,
               byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

/* Persistent harness context --------------------------------------- */

struct Harness {
    MqttClient client;
    MqttNet    net;
    std::vector<byte> tx_buf;
    std::vector<byte> rx_buf;
    bool inited = false;
};

Harness g_h;

bool EnsureInit() {
    if (g_h.inited)
        return true;

    memset(&g_h.client, 0, sizeof(g_h.client));
    memset(&g_h.net, 0, sizeof(g_h.net));

    g_h.tx_buf.assign(1024, 0);
    g_h.rx_buf.assign(1024, 0);

    g_h.net.connect    = net_connect;
    g_h.net.read       = net_read;
    g_h.net.write      = net_write;
    g_h.net.disconnect = net_disconnect;
    g_h.net.context    = &g_h;

    int rc = MqttClient_Init(&g_h.client, &g_h.net, message_cb,
                             g_h.tx_buf.data(), (int)g_h.tx_buf.size(),
                             g_h.rx_buf.data(), (int)g_h.rx_buf.size(),
                             1000 /* timeout ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_h.inited = true;
    return true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1)
        return 0;

    if (!EnsureInit())
        return 0;

    /* Build the stream the client will "read" from the network.
     *
     * Byte 0 selects which PublishResp packet type we drive. We force
     * the top nibble to one of PUBLISH_ACK/REC/REL/COMP so DecodePacket
     * enters the MqttDecode_PublishResp branch; the low nibble and the
     * rest of the stream are left to the fuzzer. */
    std::vector<byte> stream;
    stream.reserve(size);

    static const byte kRespTypes[4] = {
        (byte)(MQTT_PACKET_TYPE_PUBLISH_ACK  << 4),
        (byte)(MQTT_PACKET_TYPE_PUBLISH_REC  << 4),
        (byte)(MQTT_PACKET_TYPE_PUBLISH_REL  << 4),
        (byte)(MQTT_PACKET_TYPE_PUBLISH_COMP << 4),
    };

    byte sel     = data[0];
    byte type_hi = kRespTypes[sel & 0x03];
    /* Preserve low-nibble flags from the fuzzer so the flag/qos path
     * still gets exercised, but keep the packet-type nibble fixed. */
    byte first   = (byte)(type_hi | (sel & 0x0F));

    stream.push_back(first);
    /* Splice the remainder of the fuzz input verbatim: this is the
     * remaining-length VBI, packet id, reason code, props_len VBI and
     * property bytes -- all owned by the fuzzer, unclamped. */
    for (size_t i = 1; i < size; i++)
        stream.push_back((byte)data[i]);

    g_stream.data = stream.data();
    g_stream.size = stream.size();
    g_stream.pos  = 0;

    /* Reset per-input message/packet state without touching members
     * whose names we cannot see. Zeroing the whole msg object puts the
     * MqttMsgStat (which is at the top of the object) back to
     * MQTT_MSG_BEGIN (== 0), which is exactly what WaitType expects. */
    memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));
    g_h.client.packet.buf_len = 0;
    g_h.client.packet.stat    = MQTT_PK_BEGIN;
    g_h.client.read.pos       = 0;
    g_h.client.read.len       = 0;

    /* Drive the decode path. This routes through:
     *   WaitType -> MqttPacket_Read (fills rx_buf from net_read) ->
     *   DecodePacket -> MqttDecode_PublishResp -> MqttDecode_Props ->
     *   MqttDecode_Vbi
     */
    (void)MqttClient_WaitMessage(&g_h.client, 1000);

    /* Free any properties the decode may have allocated so we don't
     * leak across iterations (the library owns the msg buffers, but
     * props are heap-allocated during decode). */
#ifdef WOLFMQTT_V5
    if (g_h.client.msg.publish_resp.props != nullptr) {
        MqttProps_Free(g_h.client.msg.publish_resp.props);
        g_h.client.msg.publish_resp.props = nullptr;
    }
    if (g_h.client.msg.publish.props != nullptr) {
        MqttProps_Free(g_h.client.msg.publish.props);
        g_h.client.msg.publish.props = nullptr;
    }
#endif

    return 0;
}
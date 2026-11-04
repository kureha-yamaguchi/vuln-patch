#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Per-input receive state: the library pulls bytes from here via the recv cb */
namespace {
struct RecvState {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};
RecvState g_recv;

uint8_t g_tx_buf[4096];
uint8_t g_rx_buf[4096];

MqttClient g_client;
MqttNet    g_net;
bool       g_inited = false;

int mqtt_connect_cb(void* context, const char* host, word16 port,
                    int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = (g_recv.pos < g_recv.len) ? (g_recv.len - g_recv.pos) : 0;
    if (remain == 0) {
        /* Nothing left: signal error so the client stops waiting */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len < remain ? (size_t)buf_len : remain;
    memcpy(buf, g_recv.buf + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

int mqtt_write_cb(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend we wrote everything (the SUBSCRIBE/UNSUBSCRIBE request) */
    return buf_len;
}

int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

bool ensure_init() {
    if (g_inited) return true;
    memset(&g_net, 0, sizeof(g_net));
    g_net.connect    = mqtt_connect_cb;
    g_net.read       = mqtt_recv_cb;
    g_net.write      = mqtt_write_cb;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context    = nullptr;

    memset(&g_client, 0, sizeof(g_client));
    int rc = MqttClient_Init(&g_client, &g_net, nullptr,
                             g_tx_buf, (int)sizeof(g_tx_buf),
                             g_rx_buf, (int)sizeof(g_rx_buf),
                             1000);
    if (rc != MQTT_CODE_SUCCESS) return false;
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
    g_inited = true;
    return true;
}
} /* namespace */

/*
 * H6: MqttDecode_UnsubscribeAck.
 *
 * We build an MQTT v5 UNSUBACK (0xB0) container in the recv stream:
 *   [0xB0][remaining-length VBI][packet id hi][packet id lo]
 *   [props_len VBI][property bytes...][reason codes...]
 *
 * The fuzzer owns the remaining-length byte(s), props_len VBI and the
 * property payload, so it can make props_len exceed the actual received
 * bytes and drive MqttDecode_Props -> MqttDecode_Vbi with a wrapped
 * (buf_len - (buf - pbuf)) length.
 *
 * Route: MqttClient_Unsubscribe -> MqttClient_WaitType ->
 *        MqttClient_DecodePacket (UNSUBSCRIBE_ACK) ->
 *        MqttDecode_UnsubscribeAck -> MqttDecode_Props / MqttDecode_Vbi.
 */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;
    if (!ensure_init()) return 0;

    /* First byte selects the packet id used in the request so WaitType
       matching has a chance; the rest is spliced into the UNSUBACK body. */
    word16 packet_id = (word16)(((unsigned)data[0] << 8) | data[1]);
    if (packet_id == 0) packet_id = 1; /* unsubscribe requires nonzero id */

    const uint8_t* body = data + 2;
    size_t body_len = size - 2;

    /* Build the UNSUBACK packet the recv callback will serve.
       Fixed header type = 0xB0 (UNSUBACK). We let the fuzzer own the
       remaining-length and everything after it: we copy body verbatim as
       the "remaining" bytes, and compute a remaining-length VBI from the
       body length but DO NOT clamp body contents. This means the declared
       remaining length and the props_len inside can disagree with what is
       actually present. */
    std::vector<uint8_t> pkt;
    pkt.reserve(body_len + 8);

    pkt.push_back(0xB0); /* UNSUBACK fixed header */

    /* Encode remaining length as VBI for body_len. Keep it honest-ish so
       MqttDecode_FixedHeader accepts; the sibling bug lives in the
       props_len math inside the body, which the fuzzer controls. */
    {
        uint32_t rl = (uint32_t)body_len;
        do {
            uint8_t enc = rl & 0x7F;
            rl >>= 7;
            if (rl > 0) enc |= 0x80;
            pkt.push_back(enc);
        } while (rl > 0);
    }

    /* The body: packet id (2 bytes) + props_len VBI + props + reason codes,
       all taken straight from the fuzz input so props_len can overrun. */
    for (size_t i = 0; i < body_len; i++) {
        pkt.push_back(body[i]);
    }

    /* Serve this packet to the recv callback. */
    g_recv.buf = pkt.data();
    g_recv.len = pkt.size();
    g_recv.pos = 0;

    /* Build an UNSUBSCRIBE request whose response we wait for. The topic
       strings are irrelevant to the response decode; the write callback
       swallows the request bytes. */
    MqttUnsubscribe unsub;
    memset(&unsub, 0, sizeof(unsub));
    unsub.packet_id = packet_id;

    MqttTopic topic;
    memset(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos = MQTT_QOS_0;

    unsub.topic_count = 1;
    unsub.topics = &topic;

    /* Reset per-call client packet state so WaitType starts fresh. */
    g_client.msg.stat = MQTT_MSG_BEGIN;
    memset(&g_client.msg, 0, sizeof(g_client.msg));

    /* Drive the real public API: this sends the unsubscribe then waits for
       and decodes the UNSUBACK we staged, routing into
       MqttDecode_UnsubscribeAck -> MqttDecode_Props -> MqttDecode_Vbi. */
    (void)MqttClient_Unsubscribe(&g_client, &unsub);

    /* Free any props the decode allocated and hung off the unsub object. */
#ifdef WOLFMQTT_V5
    if (unsub.props != nullptr) {
        MqttProps_Free(unsub.props);
        unsub.props = nullptr;
    }
    if (unsub.ack.props != nullptr) {
        MqttProps_Free(unsub.ack.props);
        unsub.ack.props = nullptr;
    }
#endif

    return 0;
}
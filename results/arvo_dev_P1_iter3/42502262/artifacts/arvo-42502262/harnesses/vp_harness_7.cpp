#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H1 harness: drive the PoC bytes into MqttClient_DecodePacket via the
 * MqttClient_Subscribe path (and, for a distinct route, MqttClient_Unsubscribe).
 *
 * The reference fuzzer feeds the fuzz bytes to the simulated network buffer
 * (mqtt_recv returns them to MqttPacket_Read). We keep that exact mapping:
 * the fuzzed (data,size) is the raw wire buffer that MqttPacket_Read sees.
 *
 * The attacker-controlled type byte (data[0]) selects which per-type decoder
 * MqttClient_DecodePacket dispatches to, while the caller supplies a small
 * fixed-size ack object (MqttSubscribeAck / MqttUnsubscribeAck). We do NOT
 * clamp that type byte: libFuzzer may flip it to any packet type so that a
 * decoder larger than the caller object runs and writes past the end of the
 * heap-allocated ack.
 */

namespace {

struct Harness {
    MqttClient client;
    MqttNet    net;

    /* network simulation buffer: the raw fuzz bytes */
    const uint8_t* feed_data = nullptr;
    size_t         feed_size = 0;
    size_t         feed_pos  = 0;

    /* client tx/rx buffers */
    std::vector<uint8_t> tx_buf;
    std::vector<uint8_t> rx_buf;

    bool inited = false;
};

/* network recv: hand the fuzz bytes to MqttPacket_Read a chunk at a time */
int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    Harness* h = static_cast<Harness*>(context);
    if (h == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remaining = (h->feed_pos < h->feed_size)
                           ? (h->feed_size - h->feed_pos) : 0;
    if (remaining == 0) {
        /* no more bytes: signal network end so the client bails out */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (static_cast<size_t>(buf_len) < remaining)
                   ? static_cast<size_t>(buf_len) : remaining;
    memcpy(buf, h->feed_data + h->feed_pos, n);
    h->feed_pos += n;
    return static_cast<int>(n);
}

/* network write: swallow everything successfully */
int mqtt_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len;
}

int mqtt_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a minimal MQTT header to get anywhere interesting. */
    if (size < 2 || size > (1u << 20)) {
        return 0;
    }

    Harness h;
    memset(&h.client, 0, sizeof(h.client));
    memset(&h.net, 0, sizeof(h.net));

    h.feed_data = data;
    h.feed_size = size;
    h.feed_pos  = 0;

    h.net.connect    = mqtt_connect;
    h.net.read       = mqtt_recv;
    h.net.write      = mqtt_write;
    h.net.disconnect = mqtt_disconnect;
    h.net.context    = &h;

    /* Generously sized client buffers: this is NOT the object the overflow
     * targets; the overflow targets the small caller ack object. We make the
     * rx/tx buffers large so MqttPacket_Read happily returns an attacker-chosen
     * remaining length (captured into client->packet.buf_len) and feeds it to
     * MqttClient_DecodePacket. */
    h.tx_buf.assign(2048, 0);
    h.rx_buf.assign(4096, 0);

    int rc = MqttClient_Init(&h.client, &h.net, nullptr,
                             h.tx_buf.data(), (int)h.tx_buf.size(),
                             h.rx_buf.data(), (int)h.rx_buf.size(),
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }
    h.inited = true;

#ifdef WOLFMQTT_V5
    h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Carve a small control byte from the tail of the input to decide whether
     * we take the SUBSCRIBE route (H1 primary) or UNSUBSCRIBE route (sibling,
     * reproduces anchor). The main wire payload stays intact at the head so the
     * recorded PoC maps straight through to MqttPacket_Read. */
    uint8_t route_sel = data[size - 1] & 0x01;

    /* Build a subscribe request. Its stat is set to MQTT_MSG_WAIT so that
     * MqttClient_Subscribe skips the encode/send and goes straight into
     * MqttClient_WaitType -> MqttPacket_Read -> MqttClient_DecodePacket,
     * carrying the fixed-size MqttSubscribeAck ack object. The attacker-chosen
     * type byte in the wire buffer then selects which per-type decoder runs
     * against that small ack object. */
    MqttTopic topic;
    memset(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos = MQTT_QOS_0;

    if (route_sel == 0) {
        MqttSubscribe subscribe;
        memset(&subscribe, 0, sizeof(subscribe));
        subscribe.packet_id = 1;
        subscribe.topic_count = 1;
        subscribe.topics = &topic;
        subscribe.stat = MQTT_MSG_WAIT; /* skip send, go straight to wait/decode */

        /* H1: drive the fuzzed packet into DecodePacket via the Subscribe path.
         * The caller object here is subscribe.ack (MqttSubscribeAck). A type
         * byte selecting a larger decoder overflows it — the sibling of the
         * recorded Unsubscribe crash. */
        rc = MqttClient_Subscribe(&h.client, &subscribe);
        (void)rc;

#ifdef WOLFMQTT_V5
        if (subscribe.ack.props != nullptr) {
            MqttClient_PropsFree(subscribe.ack.props);
        }
#endif
    } else {
        /* Sibling / anchor route: Unsubscribe path (the original PoC's site). */
        MqttUnsubscribe unsubscribe;
        memset(&unsubscribe, 0, sizeof(unsubscribe));
        unsubscribe.packet_id = 1;
        unsubscribe.topic_count = 1;
        unsubscribe.topics = &topic;
        unsubscribe.stat = MQTT_MSG_WAIT; /* skip send, go to wait/decode */

        rc = MqttClient_Unsubscribe(&h.client, &unsubscribe);
        (void)rc;

#ifdef WOLFMQTT_V5
        if (unsubscribe.ack.props != nullptr) {
            MqttClient_PropsFree(unsubscribe.ack.props);
        }
#endif
    }

    MqttClient_DeInit(&h.client);
    return 0;
}
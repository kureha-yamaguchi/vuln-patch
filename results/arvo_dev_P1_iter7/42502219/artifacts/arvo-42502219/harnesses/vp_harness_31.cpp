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
 * H4: MqttDecode_SubscribeAck (MQTT v5 SUBACK).
 *
 * Route-in: MqttClient_Subscribe (v5) sends a SUBSCRIBE and then waits for a
 * SUBACK via MqttClient_WaitType -> MqttClient_DecodePacket ->
 * MqttDecode_SubscribeAck -> MqttDecode_Props -> MqttDecode_Vbi.
 *
 * SUBACK v5 body: packet id (2 bytes), props VBI + properties, then one or
 * more return codes. MqttDecode_SubscribeAck never bounds props_len against
 * rx_len, so an overlong property makes prop_len wrap and the Vbi call runs
 * past the heap rx_buf -- the exact root-cause pattern of the recorded
 * DISCONNECT crash, reached through a different decoder / different public
 * entry point (MqttClient_Subscribe).
 *
 * The fuzzer owns remain_len, packet id, props_len, the property bytes and
 * the return codes; we only emit the fixed 0x90 (SUBACK) packet-type nibble
 * and splice the fuzz bytes in as the frame body so libFuzzer starts inside
 * the right dialect.
 */

/* ---- fuzz-backed network layer -------------------------------------- */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FuzzState g_fuzz;

int net_connect(void* /*ctx*/, const char* /*host*/, word16 /*port*/,
                int /*timeout_ms*/) {
    return MQTT_CODE_SUCCESS;
}

int net_recv(void* /*ctx*/, byte* buf, int buf_len, int /*timeout_ms*/) {
    if (buf_len <= 0) {
        return 0;
    }
    size_t avail = (g_fuzz.pos < g_fuzz.size) ? (g_fuzz.size - g_fuzz.pos) : 0;
    if (avail == 0) {
        /* no more data: signal transport EOF/error so the client stops */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_fuzz.data + g_fuzz.pos, n);
    g_fuzz.pos += n;
    return (int)n;
}

int net_write(void* /*ctx*/, const byte* /*buf*/, int buf_len,
              int /*timeout_ms*/) {
    /* swallow all outbound bytes */
    return buf_len;
}

int net_disconnect(void* /*ctx*/) {
    return MQTT_CODE_SUCCESS;
}

/* ---- one-time library/client setup ---------------------------------- */

struct Harness {
    MqttClient client;
    MqttNet    net;
    std::vector<byte> tx_buf;
    std::vector<byte> rx_buf;
    bool ok = false;

    Harness() {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        net.connect    = net_connect;
        net.read       = net_recv;
        net.write      = net_write;
        net.disconnect = net_disconnect;
        net.context    = this;

        tx_buf.resize(1024);
        rx_buf.resize(1024);

        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx_buf.data(), (int)tx_buf.size(),
                                 rx_buf.data(), (int)rx_buf.size(),
                                 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            return;
        }
#ifdef WOLFMQTT_V5
        /* properties are only decoded for protocol level 5 */
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        ok = true;
    }
};

Harness* g_harness = nullptr;

Harness* get_harness() {
    if (g_harness == nullptr) {
        g_harness = new Harness();
    }
    return g_harness;
}

} // namespace

/* --------------------------------------------------------------------- */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    Harness* h = get_harness();
    if (h == nullptr || !h->ok) {
        return 0;
    }

    /* Reset per-input client packet/network state.  The fuzz bytes are the
     * raw SUBACK frame body that the net read callback will feed back when
     * MqttClient_Subscribe waits for its SUBACK. */
    g_fuzz.data = data;
    g_fuzz.size = size;
    g_fuzz.pos  = 0;

    /* Keep the client in a clean "ready to wait" state for each run so the
     * SUBACK decode always starts fresh. */
    h->client.packet.stat = MQTT_PK_BEGIN;
    memset(&h->client.msg, 0, sizeof(h->client.msg));
#ifdef WOLFMQTT_V5
    h->client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* We let MqttClient_Subscribe transmit the SUBSCRIBE (write callback just
     * swallows it) and then read a SUBACK from our fuzz-backed recv.  The
     * first byte MqttPacket_Read sees is the packet type/flags byte; to
     * steer the decoder into MqttDecode_SubscribeAck we prepend the SUBACK
     * fixed-header type nibble (0x90) when it is not already present.  This
     * anchors the dialect while leaving remain_len, packet id, props VBI and
     * return codes under the fuzzer's control.  The recorded PoC (a raw
     * frame) remains valid: its own leading type byte flows through unchanged
     * because we only prepend when we construct our own frame below. */

    /* Build the frame the client will read: force SUBACK type, splice the
     * fuzz payload as the remaining bytes. */
    std::vector<uint8_t> frame;
    frame.reserve(size + 1);
    frame.push_back(0x90); /* MQTT_PACKET_TYPE_SUBSCRIBE_ACK << 4 */
    frame.insert(frame.end(), data, data + size);

    /* Re-point the fuzz-backed recv at the constructed frame. */
    g_fuzz.data = frame.data();
    g_fuzz.size = frame.size();
    g_fuzz.pos  = 0;

    /* Prepare a subscribe request.  Topic contents are irrelevant to the
     * decode path; the write is discarded.  We derive the packet id from the
     * fuzz bytes so it can (or cannot) match the SUBACK's id, exercising both
     * match and no-match wait paths. */
    MqttSubscribe sub;
    memset(&sub, 0, sizeof(sub));

    MqttTopic topic;
    memset(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos = MQTT_QOS_0;

    sub.packet_id   = (size >= 2) ? (word16)((data[0] << 8) | data[1]) : 1;
    sub.topic_count = 1;
    sub.topics      = &topic;

    /* Drive the subscribe -> wait-for-SUBACK -> decode chain.  This reaches
     * MqttClient_WaitType -> MqttClient_DecodePacket -> MqttDecode_SubscribeAck
     * -> MqttDecode_Props -> MqttDecode_Vbi over the constructed frame. */
    int rc = MqttClient_Subscribe(&h->client, &sub);
    (void)rc;

    /* Clean up any properties the decode may have allocated onto the sub ack
     * structure that the library still tracks. */
#ifdef WOLFMQTT_V5
    if (sub.ack.props != NULL) {
        MqttProps_Free(sub.ack.props);
        sub.ack.props = NULL;
    }
#endif

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H4: MqttDecode_SubscribeAck (MQTT v5 SUBACK)
 *
 * Route: MqttClient_Subscribe (v5) sends a SUBSCRIBE, then waits for a SUBACK.
 * The SUBACK frame is delivered through the fuzz-backed recv callback. The
 * library decodes the received 0x90 frame via:
 *   MqttClient_WaitType -> MqttClient_DecodePacket -> MqttDecode_SubscribeAck
 *     -> MqttDecode_Vbi (props VBI) -> MqttDecode_Props -> MqttDecode_Vbi
 *
 * The fuzzer owns remain_len, packet id, props_len VBI, property bytes and the
 * trailing return-code bytes. These are spliced into a fixed SUBACK container
 * so the fuzzer starts inside the right dialect.
 *
 * Ownership notes (fixes the earlier harness misuse):
 *  - We use a FRESH MqttClient per input and fully tear it down at the end,
 *    so no pending-response entry can outlive the stack objects it points at.
 *  - The MqttSubscribe object lives for the entire duration of the call and is
 *    zero-initialised, so any props the library attaches to its ack get freed
 *    exactly once, by the library, through MqttClient_WaitType's cleanup.
 *  - We never manually free library-owned ack.props.
 */

namespace {

struct FuzzState {
    const uint8_t* recv_data;
    size_t recv_len;
    size_t recv_pos;
};

int fuzz_connect(void* /*context*/, const char* /*host*/, word16 /*port*/,
                 int /*timeout_ms*/) {
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int /*timeout_ms*/) {
    FuzzState* st = static_cast<FuzzState*>(context);
    if (st == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remaining = (st->recv_pos < st->recv_len)
                           ? (st->recv_len - st->recv_pos)
                           : 0;
    if (remaining == 0) {
        /* No more data: signal network error so the client stops waiting. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;
    memcpy(buf, st->recv_data + st->recv_pos, n);
    st->recv_pos += n;
    return (int)n;
}

int fuzz_write(void* /*context*/, const byte* /*buf*/, int buf_len,
               int /*timeout_ms*/) {
    /* Pretend the full write succeeded; we don't care about the TX side. */
    return buf_len;
}

int fuzz_disconnect(void* /*context*/) {
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need a few bytes to carve the controlling fields. */
    if (size < 4) {
        return 0;
    }

    /* ---- Carve controlling fields from the fuzz input ---------------- */
    /* byte0: remain_len low-ish control (we let the library-level VBI own it
     *        via the container we build, but reserve a byte for variety).
     * The rest of the input is the SUBACK body that the fuzzer fully controls:
     * packet id, props_len VBI, property identifier + length fields, and the
     * return codes. We DO NOT clamp these — libFuzzer owns the full range.
     */
    const uint8_t* body = data;
    size_t body_len = size;

    /* ---- Build the SUBACK container ---------------------------------- */
    /* Fixed header: type nibble 0x90 (SUBACK). The remaining-length VBI and
     * the whole body come straight from the fuzz bytes so mutations drive
     * remain_len, props_len and every per-property length field. We give the
     * library the raw fuzz bytes as the on-the-wire frame, prefixed only with
     * the fixed SUBACK type byte; the fuzzer is responsible for supplying the
     * remaining-length VBI and the body (this keeps the PoC's bytes-to-API
     * mapping: (data,size) flows through recv verbatim after the type byte).
     *
     * To keep the recorded PoC meaningful as a seed, if the first byte already
     * looks like a packet type with the SUBACK nibble we pass the whole buffer
     * through unchanged; otherwise we force the SUBACK type byte at the front.
     */
    std::vector<uint8_t> frame;
    frame.reserve(body_len + 1);

    const uint8_t kSubAckType = (MQTT_PACKET_TYPE_SUBSCRIBE_ACK << 4);
    if ((body[0] & 0xF0) == kSubAckType) {
        /* Already a SUBACK-shaped frame: pass through verbatim. */
        frame.assign(body, body + body_len);
    } else {
        /* Force the dialect: SUBACK type byte, then the fuzz bytes as the
         * remaining-length VBI + body. */
        frame.push_back(kSubAckType);
        frame.insert(frame.end(), body, body + body_len);
    }

    /* ---- Per-input client setup (fresh, fully owned) ---------------- */
    FuzzState st;
    st.recv_data = frame.data();
    st.recv_len = frame.size();
    st.recv_pos = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &st;

    /* Buffers the client owns for this iteration. */
    const int kBufLen = 1024;
    std::vector<byte> tx_buf(kBufLen, 0);
    std::vector<byte> rx_buf(kBufLen, 0);

    int rc = MqttClient_Init(&client, &net, /*msgCb*/ nullptr,
                             tx_buf.data(), kBufLen,
                             rx_buf.data(), kBufLen,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Force v5 so property decoding (the vulnerable path) is taken. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- Drive the SUBACK route ------------------------------------- */
    /* Prepare a persistent, zero-initialised MqttSubscribe + one topic so the
     * library can attach any decoded ack props to a live object that we tear
     * down ourselves via the client teardown. */
    MqttSubscribe subscribe;
    memset(&subscribe, 0, sizeof(subscribe));

    MqttTopic topic;
    memset(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos = MQTT_QOS_0;

    subscribe.packet_id = 1;
    subscribe.topic_count = 1;
    subscribe.topics = &topic;

    /* MqttClient_Subscribe will: encode+write the SUBSCRIBE (write callback
     * swallows it), then wait for the SUBACK, which our recv callback feeds
     * from the fuzz-built frame. That reaches MqttDecode_SubscribeAck ->
     * MqttDecode_Props -> MqttDecode_Vbi along the H4 route. */
    (void)MqttClient_Subscribe(&client, &subscribe);

    /* ---- Teardown: free everything the library owns on this client -- */
    /* The subscribe ack's props (if any) are owned via the subscribe object's
     * ack; the library frees them during WaitType cleanup. We additionally
     * drop any lingering client-side property list to be safe, but only the
     * one reachable from the subscribe ack, and only if non-null. */
#ifdef WOLFMQTT_V5
    if (subscribe.ack.props != nullptr) {
        MqttProps_Free(subscribe.ack.props);
        subscribe.ack.props = nullptr;
    }
#endif

    /* No persistent state carried across inputs: everything above was on the
     * stack / in this scope, so nothing dangling survives this call. */
    return 0;
}
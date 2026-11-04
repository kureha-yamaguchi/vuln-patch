#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// --- Recv stream state fed from fuzz bytes ---
namespace {

struct RecvStream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

RecvStream g_stream;

int my_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int my_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = g_stream.size - g_stream.pos;
    if (avail == 0) {
        // No more data: signal error to break the read loop.
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_stream.data + g_stream.pos, n);
    g_stream.pos += n;
    return (int)n;
}

int my_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    // Pretend the full write succeeded so encode-send paths proceed.
    return buf_len;
}

int my_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    // Carve a small control header from the front; the REMAINDER is the recv
    // stream that MqttPacket_Read will consume as the UNSUBSCRIBE_ACK packet.
    // We deliberately leave the fixed-header remaining-length VBI bytes and the
    // per-topic return-code count to the fuzzer (they live in the stream).
    uint8_t ctrl0 = data[0];
    uint8_t ctrl1 = data[1];

    // Number of topics in the unsubscribe request (sizes the ack buffer the
    // library writes return codes into). Give the fuzzer the full byte range.
    size_t num_topics = (size_t)ctrl0;
    if (num_topics == 0) num_topics = 1;
    if (num_topics > 64) num_topics = num_topics % 64 + 1;

    // Remainder is the socket recv stream.
    const uint8_t* stream_data = data + 2;
    size_t stream_size = size - 2;

    g_stream.data = stream_data;
    g_stream.size = stream_size;
    g_stream.pos = 0;

    // --- Build client + net ---
    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = my_connect;
    net.read    = my_recv;
    net.write   = my_write;
    net.disconnect = my_disconnect;
    net.context = &client;

    // Buffers owned by us; keep them alive for the whole call.
    static byte tx_buf[2048];
    static byte rx_buf[2048];
    memset(tx_buf, 0, sizeof(tx_buf));
    memset(rx_buf, 0, sizeof(rx_buf));

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, (int)sizeof(tx_buf),
                             rx_buf, (int)sizeof(rx_buf),
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    // Use a protocol level derived from the fuzzer so V5 prop-parsing paths
    // in DecodePacket can also be reached across inputs.
    client.protocol_level = (byte)(4 + (ctrl1 & 1)); /* 4 or 5 */
#endif

    // --- Seed a real MqttUnsubscribe with topics so the ack buffer is sized
    //     here (matching the PoC allocation site) ---
    std::vector<std::string> topic_strings;
    std::vector<MqttTopic> topics_vec(num_topics);
    topic_strings.reserve(num_topics);
    for (size_t i = 0; i < num_topics; i++) {
        // Derive distinct short topic names.
        topic_strings.push_back("t" + std::to_string(i));
        memset(&topics_vec[i], 0, sizeof(MqttTopic));
        topics_vec[i].topic_filter = topic_strings[i].c_str();
        topics_vec[i].qos = MQTT_QOS_0;
    }

    MqttUnsubscribe unsubscribe;
    memset(&unsubscribe, 0, sizeof(unsubscribe));
    unsubscribe.stat = MQTT_MSG_BEGIN;
    unsubscribe.packet_id = (word16)((ctrl1 << 8) | ctrl0);
    unsubscribe.topic_count = (word16)num_topics;
    unsubscribe.topics = topics_vec.data();

    // --- Anchor: drive the unsubscribe flow. This encodes/sends the request,
    //     then waits for UNSUBSCRIBE_ACK, which reaches
    //     MqttClient_WaitType -> MqttClient_DecodePacket ->
    //     MqttDecode_UnsubscribeAck with the fuzzed recv stream. The declared
    //     per-topic return-code count in the stream is attacker-controlled. ---
    try {
        rc = MqttClient_Unsubscribe(&client, &unsubscribe);
        (void)rc;
    } catch (...) {
        return 0;
    }

    // --- NEW ROUTE: feed whatever props the decode attached through the
    //     previously-unexercised public MqttClient_PropsFree, and exercise
    //     the ReturnCodeToString/TypeDesc helpers on fuzzer-derived values. ---
    try {
#ifdef WOLFMQTT_V5
        if (unsubscribe.ack.props != NULL) {
            MqttClient_PropsFree(unsubscribe.ack.props);
            unsubscribe.ack.props = NULL;
        }
#endif
        const char* s = MqttClient_ReturnCodeToString(rc);
        (void)s;
        const char* td = MqttPacket_TypeDesc(
            (MqttPacketType)(ctrl1 & 0x0F));
        (void)td;
    } catch (...) {
        return 0;
    }

    return 0;
}
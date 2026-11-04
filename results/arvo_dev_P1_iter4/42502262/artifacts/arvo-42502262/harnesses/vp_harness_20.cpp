#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <string>

/* Mirror the reference harness's buffer sizes */
#define RX_BUF_SIZE 1024
#define TX_BUF_SIZE 1024
#define MAX_TOPICS 50

namespace {

/* Mock transport state: feed fuzz bytes as recv payload, exactly like the
 * reference harness's recv() does. */
struct FuzzTransport {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int mqtt_connect_cb(void *context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzTransport* t = static_cast<FuzzTransport*>(context);
    if (t == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (t->pos >= t->size) {
        /* nothing left to deliver */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t avail = t->size - t->pos;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, t->data + t->pos, n);
    t->pos += n;
    return (int)n;
}

static int mqtt_write_cb(void *context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend all bytes are written */
    return buf_len;
}

static int mqtt_disconnect_cb(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    /* Use the project's own Datasource to carve the structured prefix exactly
     * the way the reference harness does, so that the recorded PoC maps onto
     * the same fields. The REMAINDER of the input is what ends up being fed to
     * the mock recv (the packet bytes DecodePacket parses). */
    fuzzing::datasource::Datasource ds(data, size);

    /* Build the topic list / subscribe parameters from the datasource, same as
     * the reference harness's Topics + GetPacketId pattern. */
    std::vector<std::string> topic_strings;
    std::vector<MqttTopic> topic_array;
    word16 packet_id = 0;

    try {
        const auto numTopics = ds.Get<uint16_t>() % (MAX_TOPICS + 1);
        for (size_t i = 0; i < numTopics; i++) {
            std::string s = ds.Get<std::string>();
            MqttQoS qos;
            switch (ds.Get<uint8_t>() % 3) {
                case 0: qos = MQTT_QOS_0; break;
                case 1: qos = MQTT_QOS_1; break;
                default: qos = MQTT_QOS_2; break;
            }
            topic_strings.push_back(std::move(s));
            MqttTopic t;
            memset(&t, 0, sizeof(t));
            t.qos = qos;
            topic_array.push_back(t);
        }
        /* fix up pointers after vector is stable */
        for (size_t i = 0; i < topic_array.size(); i++) {
            topic_array[i].topic_filter = topic_strings[i].c_str();
        }
        packet_id = ds.Get<uint16_t>();
    } catch (...) {
        /* datasource exhausted while building structure; still proceed with
         * whatever we've got */
    }

    if (topic_array.empty()) {
        /* ensure at least one topic so MqttEncode_Subscribe produces a packet
         * and the WaitType state machine advances into DecodePacket */
        topic_strings.push_back(std::string("a"));
        MqttTopic t;
        memset(&t, 0, sizeof(t));
        t.qos = MQTT_QOS_0;
        t.topic_filter = topic_strings.back().c_str();
        topic_array.push_back(t);
    }

    /* The bytes that remain in the datasource are what the mock recv hands to
     * the client; this is the SUBSCRIBE_ACK packet that DecodePacket parses.
     * We retrieve the unconsumed tail. */
    std::vector<uint8_t> recv_payload;
    try {
        /* Grab a chunk of remaining data as raw payload. */
        auto rest = ds.GetData(0);
        recv_payload.assign(rest.begin(), rest.end());
    } catch (...) {
        /* fall back: use the whole buffer if GetData is unavailable/throws */
        recv_payload.assign(data, data + size);
    }

    if (recv_payload.empty()) {
        recv_payload.assign(data, data + size);
    }

    /* Make the first header byte announce a SUBSCRIBE_ACK packet (type nibble
     * 0x90). This steers MqttClient_DecodePacket into the
     * MQTT_PACKET_TYPE_SUBSCRIBE_ACK branch -> MqttDecode_SubscribeAck, which
     * is the H1 sibling of the recorded UNSUBSCRIBE_ACK crash. The fuzzer owns
     * the remaining-length varint and the per-topic ack-code list length, so we
     * do NOT clamp those. */
    if (!recv_payload.empty()) {
        recv_payload[0] =
            (byte)(MQTT_PACKET_TYPE_SUBSCRIBE_ACK << 4);
    }

    /* ---- build a client with the mock transport ---- */

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    FuzzTransport transport;
    transport.data = recv_payload.data();
    transport.size = recv_payload.size();
    transport.pos = 0;

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = &transport;

    static byte* s_tx_buf = nullptr;
    static byte* s_rx_buf = nullptr;
    if (s_tx_buf == nullptr) {
        s_tx_buf = (byte*)malloc(TX_BUF_SIZE);
        s_rx_buf = (byte*)malloc(RX_BUF_SIZE);
    }
    if (s_tx_buf == nullptr || s_rx_buf == nullptr) {
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, NULL,
        s_tx_buf, TX_BUF_SIZE,
        s_rx_buf, RX_BUF_SIZE,
        1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Build the subscribe request. */
    MqttSubscribe subscribe;
    memset(&subscribe, 0, sizeof(subscribe));
    subscribe.packet_id = packet_id;
    subscribe.topic_count = (word16)topic_array.size();
    subscribe.topics = topic_array.data();
    subscribe.stat = MQTT_MSG_BEGIN;

    /* ROUTE: drive the SUBSCRIBE public entry point. This encodes & "writes"
     * the subscribe, then calls MqttClient_WaitType waiting for a
     * SUBSCRIBE_ACK; the mock recv feeds our crafted SUBSCRIBE_ACK packet,
     * which MqttClient_DecodePacket dispatches to MqttDecode_SubscribeAck.
     * A declared ack-code count exceeding the actual rx buffer triggers the
     * same class of 1-byte write overflow as the recorded Unsubscribe PoC. */
    rc = MqttClient_Subscribe(&client, &subscribe);

#ifdef WOLFMQTT_V5
    if (subscribe.ack.props != NULL) {
        MqttClient_PropsFree(subscribe.ack.props);
    }
#endif

    (void)rc;
    return 0;
}
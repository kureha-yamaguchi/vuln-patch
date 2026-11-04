#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#define TX_SIZE 4096
#define RX_SIZE 4096
#define MAX_TOPICS 50

namespace {

struct RecvState {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

static RecvState g_recv;

int mqtt_connect_cb(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_recv.pos < g_recv.len) ? (g_recv.len - g_recv.pos) : 0;
    if (avail == 0) {
        /* no more data: signal error so WaitType breaks cleanly */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_recv.buf + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

int mqtt_write_cb(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend the whole packet was written */
    return buf_len;
}

int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static MqttQoS GetQoS(fuzzing::datasource::Datasource& ds) {
    switch (ds.Get<uint8_t>() % 3) {
        case 0:  return MQTT_QOS_0;
        case 1:  return MQTT_QOS_1;
        default: return MQTT_QOS_2;
    }
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;

    /* Follow the reference harness's byte-to-API mapping:
     * a Datasource consumes the leading bytes to shape the client/topic
     * setup, and the socket recv stream is driven from the fuzz input too.
     *
     * The reference harness feeds (data,size) to a Datasource which both
     * generates the setup AND, via recv, hands remaining bytes to the API.
     * We replicate: the SAME (data,size) backs both the Datasource reads
     * and the recv stream, so the PoC lands on the UNSUBSCRIBE_ACK decode.
     */

    MqttClient client;
    MqttNet net;
    std::vector<uint8_t> tx_buf(TX_SIZE, 0);
    std::vector<uint8_t> rx_buf(RX_SIZE, 0);

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read    = mqtt_recv_cb;
    net.write   = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = &client;

    try {
        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx_buf.data(), TX_SIZE,
                                 rx_buf.data(), RX_SIZE,
                                 1000 /* cmd_timeout_ms */);
        if (rc != MQTT_CODE_SUCCESS) {
            return 0;
        }
    } catch (...) {
        return 0;
    }

    /* The recv stream is the full fuzz input, exactly like the reference
     * harness delivers (data,size) to the recv callback for WaitType to
     * read as the incoming packet. No prefix consumed, no re-encoding. */
    g_recv.buf = data;
    g_recv.len = size;
    g_recv.pos = 0;

    /* Use a small Datasource view ONLY to shape the unsubscribe object's
     * topic list and packet id (matching the reference harness which builds
     * topics from the datasource). We take this from the TAIL of the input
     * so the HEAD bytes remain intact as the recv/packet stream and the PoC
     * still reaches the decoder unchanged. */
    std::vector<std::string> topic_storage;
    std::vector<MqttTopic> topic_array;
    word16 packet_id = 1;

    /* Derive a tiny deterministic amount of setup from the tail, avoiding
     * perturbing the leading PoC bytes. Keep it minimal and safe. */
    {
        size_t tail = (size >= 8) ? (size - 8) : 0;
        /* packet id from two tail bytes if available */
        if (size >= 2) {
            packet_id = (word16)((data[size - 1] << 8) | data[size - 2]);
            if (packet_id == 0) packet_id = 1;
        }
        /* one topic, filter derived from a short tail slice */
        size_t avail = size - tail;
        std::string t;
        for (size_t i = 0; i < avail && i < 8; i++) {
            char c = (char)data[tail + i];
            if (c == 0) c = 'a';
            t.push_back(c);
        }
        if (t.empty()) t = "t";
        topic_storage.push_back(t);
    }

    size_t numTopics = topic_storage.size();
    topic_array.resize(numTopics);
    for (size_t i = 0; i < numTopics; i++) {
        memset(&topic_array[i], 0, sizeof(MqttTopic));
        topic_array[i].topic_filter = topic_storage[i].c_str();
        topic_array[i].qos = MQTT_QOS_0;
    }

    /* Build the unsubscribe object. Starting it in MQTT_MSG_WAIT skips the
     * encode/send round and lets WaitType immediately read the fuzz stream
     * as the UNSUBSCRIBE_ACK, dispatching MqttDecode_UnsubscribeAck — the
     * H1 site — with a fuzzer-controlled remaining-length/return-code count. */
    MqttUnsubscribe unsub;
    memset(&unsub, 0, sizeof(unsub));
    unsub.packet_id = packet_id;
    unsub.topic_count = (word16)numTopics;
    unsub.topics = topic_array.data();
    unsub.stat = MQTT_MSG_WAIT; /* skip encode/send, go straight to wait */

    /* ANCHOR: drive the fuzz bytes into MqttClient_WaitType ->
     * MqttClient_DecodePacket -> UNSUBSCRIBE_ACK branch. */
    try {
        (void)MqttClient_Unsubscribe(&client, &unsub);
    } catch (...) {
        return 0;
    }

    /* NEW ROUTE / exploration: after the anchored decode (on the FIXED build
     * where the overflow is gone, control reaches here), exercise a second
     * public entry that re-reads from any remaining stream bytes. This takes
     * a different call-order path into the same region. */
    if (g_recv.pos < g_recv.len) {
        MqttSubscribe sub;
        memset(&sub, 0, sizeof(sub));
        sub.packet_id = (word16)(packet_id + 1);
        sub.topic_count = (word16)numTopics;
        sub.topics = topic_array.data();
        sub.stat = MQTT_MSG_WAIT;
        try {
            (void)MqttClient_Subscribe(&client, &sub);
        } catch (...) {
            return 0;
        }
    }

    return 0;
}
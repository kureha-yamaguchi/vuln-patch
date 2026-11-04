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
 * Sibling-bug harness for the heap-buffer-overflow originally observed in
 * MqttClient_DecodePacket, reached through MqttClient_Unsubscribe ->
 * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket.
 *
 * Root cause: DecodePacket trusts client->packet.buf_len (the number of bytes
 * MqttPacket_Read returned, derived from the attacker-supplied fixed header
 * "remaining length") as the usable extent of client->rx_buf, and the
 * per-packet MqttDecode_* routines then write into that buffer (or into the
 * caller-provided packet_obj sized by the reference harness) assuming the wire
 * data is self-consistent. The PoC in the original report is the raw mqtt_recv
 * byte stream feeding MqttPacket_Read.
 *
 * The reference harness drove this through a generic Run() loop; this harness
 * instead keeps the SAME bytes-to-recv-stream mapping (the fuzz input is the
 * raw recv feed) but explicitly opens the under-fuzzed MqttClient_Unsubscribe
 * (and sibling route-ins: Subscribe, Ping_ex, Auth, WaitMessage_ex) so the
 * crash-frame call graph is exercised along paths no current target reaches.
 */

namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FeedState g_feed;

/* recv callback: hand out the fuzz input as the raw socket byte stream. */
static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = g_feed.size - g_feed.pos;
    if (avail == 0) {
        /* Signal a clean error so WaitType/PacketRead stop looping. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written so encode/write paths succeed. */
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    /* First byte selects which route-in to drive the parsed state through.
     * The remaining bytes (from offset 1) ARE the recv stream, mirroring the
     * reference harness's raw-bytes-to-socket mapping so the recorded PoC
     * stays valid as a seed. */
    const uint8_t mode = data[0];
    g_feed.data = data + 1;
    g_feed.size = size - 1;
    g_feed.pos = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = nullptr;

    /* Buffers sized like the reference harness: small, so that an attacker-
     * supplied remaining-length that exceeds them is the interesting case. */
    const int TX_SIZE = 1024;
    const int RX_SIZE = 1024;
    std::vector<uint8_t> tx_buf(TX_SIZE, 0);
    std::vector<uint8_t> rx_buf(RX_SIZE, 0);

    int rc = MqttClient_Init(&client, &net, nullptr,
                             tx_buf.data(), TX_SIZE,
                             rx_buf.data(), RX_SIZE,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#else
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* A stable topic filter / strings for the encode side. */
    const char* topic_filter = "a/b/c";

    switch (mode % 5) {
        case 0: {
            /* Primary anchor: Unsubscribe -> WaitType -> HandlePacket ->
             * DecodePacket (the original crash call graph). */
            MqttUnsubscribe unsub;
            MqttTopic topic;
            memset(&unsub, 0, sizeof(unsub));
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = topic_filter;
            topic.qos = MQTT_QOS_0;
            unsub.stat = MQTT_MSG_BEGIN;
            unsub.packet_id = 1;
            unsub.topic_count = 1;
            unsub.topics = &topic;
            rc = MqttClient_Unsubscribe(&client, &unsub);
            (void)rc;
            break;
        }
        case 1: {
            /* Sibling route: Subscribe -> WaitType -> DecodePacket
             * (SubscribeAck decode path). */
            MqttSubscribe sub;
            MqttTopic topic;
            memset(&sub, 0, sizeof(sub));
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = topic_filter;
            topic.qos = MQTT_QOS_1;
            sub.stat = MQTT_MSG_BEGIN;
            sub.packet_id = 2;
            sub.topic_count = 1;
            sub.topics = &topic;
            rc = MqttClient_Subscribe(&client, &sub);
            (void)rc;
            break;
        }
        case 2: {
            /* Sibling route: Ping_ex -> WaitType -> DecodePacket (Ping ack). */
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            ping.stat = MQTT_MSG_BEGIN;
            rc = MqttClient_Ping_ex(&client, &ping);
            (void)rc;
            break;
        }
        case 3: {
            /* Sibling route: Publish_ex -> WaitType -> HandlePacket ->
             * DecodePacket + ReadPayload (publish response handling). */
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            pub.stat = MQTT_MSG_BEGIN;
            pub.packet_id = 3;
            pub.qos = MQTT_QOS_1;
            pub.topic_name = topic_filter;
            static const char payload[] = "hello";
            pub.buffer = (byte*)payload;
            pub.total_len = (word32)(sizeof(payload) - 1);
            rc = MqttClient_Publish_ex(&client, &pub, nullptr);
            (void)rc;
            break;
        }
        case 4: {
            /* Sibling route: WaitMessage_ex drives WaitType directly over a
             * MqttObject, exercising the arbitrary-incoming-packet dispatch
             * through DecodePacket / HandlePacket. */
            MqttObject obj;
            memset(&obj, 0, sizeof(obj));
            rc = MqttClient_WaitMessage_ex(&client, &obj, 1000);
            (void)rc;
            break;
        }
    }

    /* Oracle: after any decode path the library must never report a consumed
     * packet length greater than the rx buffer it was given. If DecodePacket
     * (or MqttPacket_Read feeding it) accepted a remaining-length that exceeds
     * client->rx_buf_len, that is exactly the over-read/over-write condition
     * the original crash exhibited — catch it even if a fix merely suppressed
     * the ASan symptom. buf_len is signed (int) in the struct; a negative or
     * oversized value is equally a violation. */
    if (client.packet.buf_len > client.rx_buf_len ||
        client.packet.buf_len < 0) {
        fprintf(stderr,
                "[oracle:buf_len_exceeds_rx] packet.buf_len=%d rx_buf_len=%d\n",
                (int)client.packet.buf_len, (int)client.rx_buf_len);
        std::abort();
    }

    MqttClient_DeInit(&client);
    return 0;
}
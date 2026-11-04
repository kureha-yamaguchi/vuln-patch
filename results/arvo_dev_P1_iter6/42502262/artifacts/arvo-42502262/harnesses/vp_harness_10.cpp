#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- network feed state: the broker's replies come straight from fuzz bytes ---- */
namespace {
    const uint8_t* g_data = nullptr;
    size_t g_size = 0;
    size_t g_pos = 0;

    int feed_recv(byte* buf, int buf_len) {
        if (buf == nullptr || buf_len <= 0) {
            return MQTT_CODE_ERROR_NETWORK;
        }
        if (g_pos >= g_size) {
            /* Nothing left to feed: force a clean error so WaitType unwinds. */
            return MQTT_CODE_ERROR_NETWORK;
        }
        size_t avail = g_size - g_pos;
        size_t n = (size_t)buf_len;
        if (n > avail) n = avail;
        memcpy(buf, g_data + g_pos, n);
        g_pos += n;
        return (int)n;
    }
}

static int mqtt_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    return feed_recv(buf, buf_len);
}

static int mqtt_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded so the API advances to the WAIT state. */
    return buf_len;
}

static int mqtt_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- one-time client/net setup, reused across inputs ---- */
namespace {
    bool g_inited = false;
    MqttClient g_client;
    MqttNet g_net;
    std::vector<byte> g_tx;
    std::vector<byte> g_rx;

    bool ensure_init() {
        if (g_inited) return true;

        memset(&g_client, 0, sizeof(g_client));
        memset(&g_net, 0, sizeof(g_net));

        g_net.connect = mqtt_connect;
        g_net.read    = mqtt_recv;
        g_net.write   = mqtt_write;
        g_net.disconnect = mqtt_disconnect;
        g_net.context = nullptr;

        g_tx.assign(2048, 0);
        g_rx.assign(2048, 0);

        int rc = MqttClient_Init(&g_client, &g_net, nullptr,
                                 g_tx.data(), (int)g_tx.size(),
                                 g_rx.data(), (int)g_rx.size(),
                                 1000 /* cmd_timeout_ms */);
        if (rc != MQTT_CODE_SUCCESS) {
            return false;
        }
        g_inited = true;
        return true;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need a few control bytes plus a payload for the broker replies. */
    if (size < 8) {
        return 0;
    }
    if (!ensure_init()) {
        return 0;
    }

    /* ---- carve the controlling fields explicitly, full range to the fuzzer ---- */
    /* byte 0: protocol level (v3.1.1 vs v5 gates the protocol_level write & props) */
    byte proto_level = data[0];
    /* byte 1: packet_id low; byte 2: packet_id high -> compared vs wait_packet_id */
    word16 packet_id = (word16)(data[1] | ((word16)data[2] << 8));
    /* byte 3: QoS selector (drives the Publish ack-response branch in HandlePacket) */
    byte qos_sel = data[3] % 3;

    /* The rest is the raw broker reply stream, fed byte-for-byte into MqttPacket_Read
     * via the recv callback. The fuzzer owns the wire fixed-header type nibble and the
     * variable-header packet_id of whatever the broker "sends" -> this is exactly the
     * type/id mismatch the root cause describes. No length prefix, no re-encoding. */
    g_data = data + 4;
    g_size = size - 4;
    g_pos  = 0;

#ifdef WOLFMQTT_V5
    g_client.protocol_level = proto_level;
#else
    (void)proto_level;
#endif

    /* ============================================================
     * NEW ROUTE: MqttClient_Subscribe (not called by any accepted
     * harness). It passes &subscribe->ack (MqttSubscribeAck) to
     * WaitType with wait_type SUBSCRIBE_ACK. A broker reply whose
     * wire type is PUBLISH / CONNACK / PUBREC gets decoded by
     * DecodePacket into that smaller object -> the unchecked cast
     * writes past the allocation (H1/H7 root cause). We heap-allocate
     * the MqttSubscribe so ASan can see the overflow precisely, and
     * drive it BEFORE any unsubscribe anchor so a fixed build still
     * explores this route.
     * ============================================================ */
    {
        MqttSubscribe* subscribe =
            (MqttSubscribe*)calloc(1, sizeof(MqttSubscribe));
        MqttTopic* topic = (MqttTopic*)calloc(1, sizeof(MqttTopic));
        if (subscribe && topic) {
            static const char filt[] = "a/b";
            topic->topic_filter = filt;
            topic->qos = (MqttQoS)qos_sel;

            subscribe->stat = MQTT_MSG_BEGIN;
            subscribe->packet_id = packet_id;
            subscribe->topic_count = 1;
            subscribe->topics = topic;
        #ifdef WOLFMQTT_V5
            subscribe->protocol_level = proto_level;
        #endif
            (void)MqttClient_Subscribe(&g_client, subscribe);

        #ifdef WOLFMQTT_V5
            if (subscribe->ack.props != nullptr) {
                MqttClient_PropsFree(subscribe->ack.props);
            }
        #endif
        }
        free(topic);
        free(subscribe);
    }

    /* ============================================================
     * SECOND ROUTE / HANDLEPACKET PUBLISH-RESP branch: a QoS1/QoS2
     * Publish whose server reply first decodes to a PUBREC/PUBREL.
     * MqttClient_Publish_ex -> WaitType -> READ -> HandlePacket
     * dispatches into the PUBLISH_ACK/REC/REL/COMP case, where a
     * stack MqttPublishResp is handed to DecodePacket with the wire
     * type. If the wire type is actually PUBLISH or SUBACK the decode
     * treats resp as a larger struct -> same unchecked cast. Reset the
     * feed so this leg sees the fuzz bytes from the start too.
     * ============================================================ */
    g_pos = 0;
    {
        MqttPublish* publish =
            (MqttPublish*)calloc(1, sizeof(MqttPublish));
        if (publish) {
            static const char ptopic[] = "a/b";
            publish->stat = MQTT_MSG_BEGIN;
            publish->packet_id = packet_id;
            publish->topic_name = ptopic;
            publish->topic_name_len = (word16)strlen(ptopic);
            publish->qos = (qos_sel == 0) ? MQTT_QOS_1 : (MqttQoS)qos_sel;
            publish->total_len = 0;
            publish->buffer = nullptr;
            publish->buffer_len = 0;
            publish->buffer_pos = 0;
        #ifdef WOLFMQTT_V5
            publish->protocol_level = proto_level;
        #endif
            (void)MqttClient_Publish_ex(&g_client, publish, nullptr);

        #ifdef WOLFMQTT_V5
            if (publish->props != nullptr) {
                MqttClient_PropsFree(publish->props);
            }
        #endif
        }
        free(publish);
    }

    /* Clear feed pointers so a stale callback can't read freed data. */
    g_data = nullptr;
    g_size = 0;
    g_pos  = 0;

    return 0;
}
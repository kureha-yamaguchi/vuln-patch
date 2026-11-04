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
 * Sibling-bug harness for the heap-buffer-overflow seen in
 * MqttClient_DecodePacket reached via MqttClient_Unsubscribe.
 *
 * Root cause: the rx_buf handed to MqttClient_DecodePacket is sized by the
 * caller's expectation (a small heap buffer allocated by the fuzzer), but
 * DecodePacket / the MqttDecode_* routines trust the declared remaining
 * length in the packet header and index/write beyond the real buffer. The
 * original PoC walked the Unsubscribe path; this harness drives the SAME
 * byte-stream shape through DIFFERENT public entry points so the innermost
 * fault frame / stack differs: Subscribe, Ping, Auth, Publish and
 * WaitMessage, plus the Unsubscribe anchor. All of these funnel into
 * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket
 * through a deliberately undersized rx_buf, exercising the same assumption
 * along paths the fix may not have hardened.
 *
 * It also adds an [oracle] check: MqttClient_DecodePacket must never report
 * a decoded packet length larger than the buffer it was given.
 */

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t off;          /* read cursor into the fuzzed stream */
    bool   write_fail;
};

/* Network callbacks: feed the fuzzed stream as the "received" bytes. */

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzCtx* ctx = static_cast<FuzzCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (ctx->off >= ctx->size) {
        /* Nothing left: signal an error so WaitType unwinds cleanly. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = ctx->size - ctx->off;
    size_t n = (static_cast<size_t>(buf_len) < avail)
                   ? static_cast<size_t>(buf_len)
                   : avail;
    memcpy(buf, ctx->data + ctx->off, n);
    ctx->off += n;
    return static_cast<int>(n);
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)buf; (void)timeout_ms;
    FuzzCtx* ctx = static_cast<FuzzCtx*>(context);
    if (ctx && ctx->write_fail) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    /* Pretend the whole packet went out. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/*
 * Deliberately SMALL rx/tx buffers. The decode routines trust the declared
 * remaining-length field; a short real buffer is exactly the condition that
 * produces the heap-buffer-overflow when the header claims more bytes than
 * the buffer physically holds.
 */
constexpr int kBufSize = 256;
constexpr int kCmdTimeout = 10;

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    /* First byte selects which public entry point we drive the stream into. */
    uint8_t mode = data[0] % 6;
    /* Second byte: optionally make write fail, to exercise error unwinds. */
    bool write_fail = (data[1] & 0x80) != 0;
    /* Remaining bytes are the raw "network" stream fed to recv. */
    const uint8_t* stream = data + 2;
    size_t stream_len = size - 2;

    FuzzCtx fctx;
    fctx.data = stream;
    fctx.size = stream_len;
    fctx.off = 0;
    fctx.write_fail = write_fail;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = &fctx;

    std::vector<byte> tx_buf(kBufSize);
    std::vector<byte> rx_buf(kBufSize);

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf.data(), kBufSize,
                             rx_buf.data(), kBufSize,
                             kCmdTimeout);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* A stable topic filter string for subscribe/unsubscribe. */
    static const char kTopic[] = "a/b/c";
    MqttTopic topic;
    memset(&topic, 0, sizeof(topic));
    topic.topic_filter = kTopic;
    topic.qos = MQTT_QOS_1;

    switch (mode) {
        case 0: {
            /* ANCHOR: the original crash path. */
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));
            unsub.packet_id = 1;
            unsub.topic_count = 1;
            unsub.topics = &topic;
            unsub.stat = MQTT_MSG_BEGIN;
            rc = MqttClient_Unsubscribe(&client, &unsub);
            break;
        }
        case 1: {
            /* SIBLING: Subscribe -> WaitType(SUBSCRIBE_ACK). */
            MqttSubscribe sub;
            memset(&sub, 0, sizeof(sub));
            sub.packet_id = 2;
            sub.topic_count = 1;
            sub.topics = &topic;
            sub.stat = MQTT_MSG_BEGIN;
            rc = MqttClient_Subscribe(&client, &sub);
            break;
        }
        case 2: {
            /* SIBLING: Ping -> WaitType(PING_RESP). */
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            ping.stat = MQTT_MSG_BEGIN;
            rc = MqttClient_Ping_ex(&client, &ping);
            break;
        }
        case 3: {
#ifdef WOLFMQTT_V5
            /* SIBLING: Auth -> WaitType(AUTH). */
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            auth.stat = MQTT_MSG_BEGIN;
            auth.reason_code = MQTT_REASON_CONT_AUTH;
            rc = MqttClient_Auth(&client, &auth);
#else
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            ping.stat = MQTT_MSG_BEGIN;
            rc = MqttClient_Ping_ex(&client, &ping);
#endif
            break;
        }
        case 4: {
            /* SIBLING: Publish (QoS1/2) -> WaitType ack path. */
            static const char kPubTopic[] = "p/q";
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            pub.packet_id = 3;
            pub.topic_name = kPubTopic;
            pub.qos = MQTT_QOS_1;
            pub.total_len = 0;
            pub.buffer = nullptr;
            pub.buffer_len = 0;
            pub.stat = MQTT_MSG_BEGIN;
            rc = MqttClient_Publish_ex(&client, &pub, nullptr);
            break;
        }
        case 5:
        default: {
            /* SIBLING: WaitMessage -> decode of an arbitrary inbound packet. */
            MqttObject obj;
            memset(&obj, 0, sizeof(obj));
            rc = MqttClient_WaitMessage_ex(&client, &obj, kCmdTimeout);
            break;
        }
    }

    (void)rc;

    /*
     * [oracle] Consistency check on the packet length the client computed.
     * MqttClient_DecodePacket records the decoded packet length in
     * client.packet.buf_len. No correct decode can ever report a packet
     * larger than the rx buffer it was handed. If it does, the decoder
     * walked (and potentially wrote) past the real buffer -- the exact class
     * of bug behind the reported heap-buffer-overflow, caught here even if a
     * fix merely silenced the sanitizer symptom.
     */
    if (client.packet.buf_len > client.rx_buf_len) {
        fprintf(stderr,
                "[oracle:decode-len-exceeds-buf] packet.buf_len=%d "
                "rx_buf_len=%d\n",
                (int)client.packet.buf_len, (int)client.rx_buf_len);
        std::abort();
    }
    if (client.rx_buf != rx_buf.data()) {
        fprintf(stderr, "[oracle:rx-buf-pointer-clobbered] rx_buf moved\n");
        std::abort();
    }

    return 0;
}
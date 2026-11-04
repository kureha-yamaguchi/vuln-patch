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
 * Sibling-bug harness for the wolfMQTT MqttClient_DecodePacket family.
 *
 * The original crash was a heap-buffer-overflow WRITE reached through
 *   MqttClient_Unsubscribe -> MqttClient_WaitType -> MqttClient_HandlePacket
 *   -> MqttClient_DecodePacket
 * where the fuzzer's `recv` callback fed attacker-controlled bytes into
 * client->rx_buf, DecodePacket decoded a length/field from them, and a later
 * decode wrote past the buffer the fuzzer sized.
 *
 * To add NEW evidence we:
 *   - keep the same bytes->recv mapping (the recorded PoC stays valid: the
 *     network recv callback hands successive chunks of (data,size) back to the
 *     client), and
 *   - route the SAME input through DIFFERENT public entry points:
 *       MqttClient_Unsubscribe (the crash frame itself, not covered),
 *       MqttClient_Subscribe, MqttClient_Publish_ex, MqttClient_Auth,
 *       MqttClient_WaitMessage_ex
 *     so the stack into MqttClient_DecodePacket / MqttClient_HandlePacket
 *     differs from the already-covered Ping path, and
 *   - add an [oracle] check: MqttClient_DecodePacket must never report a
 *     successfully-decoded packet whose declared remaining length exceeds the
 *     number of bytes actually available in rx_buf (the exact invariant the
 *     overflow violated).
 */

namespace {

struct Harness {
    MqttClient client;
    MqttNet    net;

    std::vector<uint8_t> feed;   /* bytes handed to recv */
    size_t feed_pos = 0;

    std::vector<uint8_t> tx_buf;
    std::vector<uint8_t> rx_buf;

    /* oracle bookkeeping */
    int rx_avail_at_last_read = 0;
};

static Harness* g_h = nullptr;

static int net_connect(void* ctx, const char* host, word16 port, int tmo) {
    (void)ctx; (void)host; (void)port; (void)tmo;
    return MQTT_CODE_SUCCESS;
}

static int net_recv(void* ctx, byte* buf, int buf_len, int tmo) {
    (void)ctx; (void)tmo;
    if (g_h == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    Harness* h = g_h;
    if (h->feed_pos >= h->feed.size()) {
        /* Nothing more to give - signal a clean timeout/EOF-ish error so the
         * state machine unwinds rather than spinning. */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t remaining = h->feed.size() - h->feed_pos;
    size_t n = (size_t)buf_len < remaining ? (size_t)buf_len : remaining;
    memcpy(buf, h->feed.data() + h->feed_pos, n);
    h->feed_pos += n;
    return (int)n;
}

static int net_write(void* ctx, const byte* buf, int buf_len, int tmo) {
    (void)ctx; (void)buf; (void)tmo;
    /* Pretend the full write succeeded so the client proceeds to the wait. */
    return buf_len;
}

static int net_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* ---- oracle hook ---------------------------------------------------------
 * After each successful full receive the client records client->packet.buf_len
 * as the number of bytes placed in rx_buf. We cannot see inside the static
 * DecodePacket, but we can inspect the fixed header the same way it does and
 * verify the decoded remaining-length cannot describe more bytes than are
 * actually present in rx_buf. A correct implementation must never continue to
 * field-decode a packet whose claimed size exceeds the buffer.
 */
static void oracle_check(Harness* h) {
    word32 buf_len = h->client.packet.buf_len;
    if (buf_len < 2) return;
    const byte* rx = h->client.rx_buf;
    if (rx == nullptr) return;

    /* Decode the MQTT variable-byte-integer remaining length starting at
     * offset 1 (byte 0 is the fixed header type/flags). */
    word32 multiplier = 1;
    word32 value = 0;
    word32 pos = 1;
    int bytes = 0;
    while (pos < buf_len && bytes < 4) {
        byte encoded = rx[pos++];
        value += (word32)(encoded & 0x7F) * multiplier;
        bytes++;
        if ((encoded & 0x80) == 0) {
            /* total packet size = header(1) + vbi(bytes) + remaining(value) */
            word32 total = 1 + (word32)bytes + value;
            if (total > buf_len) {
                /* The library believes there is a complete packet in rx_buf
                 * (buf_len bytes), yet the fixed header says the packet needs
                 * `total` bytes. Any field decode trusting `value` will read or
                 * write past the `buf_len` bytes that were actually read.
                 * This is exactly the invariant the heap-overflow violated. */
                fprintf(stderr,
                    "[oracle:remlen-exceeds-buffer] declared total=%u > buf_len=%u "
                    "(remaining=%u, vbi_bytes=%d)\n",
                    (unsigned)total, (unsigned)buf_len,
                    (unsigned)value, bytes);
                std::abort();
            }
            return;
        }
        multiplier *= 128;
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    /* Carve one selector byte to choose the public entry path, keep the rest
     * as the network feed (same bytes->recv mapping the reference harness and
     * the recorded PoC rely on). */
    uint8_t mode = data[0] % 5;
    const uint8_t* payload = data + 1;
    size_t payload_len = size - 1;

    Harness h;
    memset(&h.client, 0, sizeof(h.client));
    memset(&h.net, 0, sizeof(h.net));

    h.feed.assign(payload, payload + payload_len);
    h.feed_pos = 0;

    /* Modestly sized tx/rx buffers so over-long declared lengths actually run
     * past the allocation (mirrors fuzzer.cpp's small heap buffers). */
    h.tx_buf.assign(1024, 0);
    h.rx_buf.assign(1024, 0);

    h.net.connect    = net_connect;
    h.net.read       = net_recv;
    h.net.write      = net_write;
    h.net.disconnect = net_disconnect;
    h.net.context    = &h;

    g_h = &h;

    int rc = MqttClient_Init(&h.client, &h.net, /*msg_cb*/ nullptr,
                             h.tx_buf.data(), (int)h.tx_buf.size(),
                             h.rx_buf.data(), (int)h.rx_buf.size(),
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        g_h = nullptr;
        return 0;
    }

#ifdef WOLFMQTT_V5
    h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Give at least one topic string for subscribe/unsubscribe. */
    MqttTopic topics[1];
    memset(topics, 0, sizeof(topics));
    topics[0].topic_filter = "a";
    topics[0].qos = MQTT_QOS_0;

    switch (mode) {
        case 0: {
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));
            unsub.packet_id = 1;
            unsub.topic_count = 1;
            unsub.topics = topics;
            unsub.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Unsubscribe(&h.client, &unsub);
            break;
        }
        case 1: {
            MqttSubscribe sub;
            memset(&sub, 0, sizeof(sub));
            sub.packet_id = 1;
            sub.topic_count = 1;
            sub.topics = topics;
            sub.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Subscribe(&h.client, &sub);
            break;
        }
        case 2: {
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            pub.packet_id = 1;
            pub.topic_name = "a";
            pub.qos = MQTT_QOS_1;
            pub.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Publish_ex(&h.client, &pub, nullptr);
            break;
        }
        case 3: {
#ifdef WOLFMQTT_V5
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            auth.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Auth(&h.client, &auth);
#else
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));
            unsub.packet_id = 1;
            unsub.topic_count = 1;
            unsub.topics = topics;
            unsub.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Unsubscribe(&h.client, &unsub);
#endif
            break;
        }
        case 4:
        default: {
            MqttObject obj;
            memset(&obj, 0, sizeof(obj));
            (void)MqttClient_WaitMessage_ex(&h.client, &obj, 1000);
            break;
        }
    }

    /* Run the invariant check against whatever the client decoded into rx_buf
     * on the way through. This catches a fix that merely suppresses the ASAN
     * symptom while still trusting an over-long declared remaining length. */
    oracle_check(&h);

    g_h = nullptr;
    return 0;
}
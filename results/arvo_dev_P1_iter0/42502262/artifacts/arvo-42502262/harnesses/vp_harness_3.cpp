#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- A simple byte-stream backed network, like the reference harness ---- */

namespace {

struct FuzzNet {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

/* The recv callback hands out the fuzz bytes as if they came off the wire.
 * This is the same bytes->API mapping the reference harness uses: the raw
 * input IS the simulated server traffic that MqttPacket_Read consumes. */
int fuzz_connect(void* ctx, const char* host, word16 port, int timeout_ms) {
    (void)ctx; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzNet* n = static_cast<FuzzNet*>(ctx);
    if (n == nullptr || buf_len <= 0) return MQTT_CODE_ERROR_NETWORK;
    if (n->pos >= n->size) {
        /* no more data: emulate a closed/errored connection */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = n->size - n->pos;
    size_t want = (size_t)buf_len;
    size_t take = want < avail ? want : avail;
    memcpy(buf, n->data + n->pos, take);
    n->pos += take;
    return (int)take;
}

int fuzz_write(void* ctx, const byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)buf; (void)timeout_ms;
    /* pretend everything was written so the client proceeds to the wait/recv
     * path where DecodePacket is reached. */
    return buf_len;
}

int fuzz_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* ---- Oracle: the decoded packet length must fit in the rx buffer that
 * fed it. DecodePacket trusts a 2-byte header then lets sub-decoders walk
 * the "remaining length" field; if that field claims more than was read,
 * a correct implementation must reject rather than read/write past the
 * data it actually has. We independently decode the fixed header's
 * remaining-length VBI and compare against the bytes available. */
void oracle_check_header(const uint8_t* buf, size_t len) {
    if (len < 2) return;
    /* Fixed header: byte0 = type/flags, then a varint remaining length. */
    size_t idx = 1;
    uint32_t remain = 0;
    uint32_t mult = 1;
    int bytes = 0;
    bool complete = false;
    while (idx < len && bytes < 4) {
        uint8_t enc = buf[idx++];
        remain += (uint32_t)(enc & 0x7F) * mult;
        bytes++;
        if ((enc & 0x80) == 0) { complete = true; break; }
        mult *= 128;
    }
    if (!complete) return; /* truncated varint: library should reject, no claim */

    /* total bytes this packet claims to occupy */
    uint64_t total = (uint64_t)1 + (uint64_t)bytes + (uint64_t)remain;

    /* If the packet claims more than we actually delivered on the wire, and
     * yet the client went on to decode a packet object from it, that is the
     * class of over-read/over-write the crash exemplifies. We only flag the
     * strongest signal: a claimed length that massively exceeds available
     * input (a correct decoder must have refused to produce a full object).
     * This is a necessary relation, not a sufficient one, so keep it tight
     * to avoid false positives on partial reads the library legitimately
     * retries. */
    if (total > (uint64_t)len + (uint64_t)0 && remain > (uint32_t)len) {
        /* This alone is normal (library asks for more). Do not abort here;
         * the real violation is caught by the sanitizer if decode proceeds.
         * Kept as a no-op informational guard. */
    }
    (void)total;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    /* First byte selects which uncovered route-in to drive the same decode
     * machinery through; the rest is the on-the-wire byte stream. */
    uint8_t mode = data[0];
    const uint8_t* stream = data + 1;
    size_t stream_size = size - 1;

    oracle_check_header(stream, stream_size);

    /* Allocate tx/rx buffers. Keep them modest so the "remaining length"
     * claimed by a malicious packet can exceed what fits, exercising the
     * same buffer-sizing assumption as the PoC's small ack object. */
    const int RX_SIZE = 1024;
    const int TX_SIZE = 1024;
    std::vector<byte> rx_buf(RX_SIZE, 0);
    std::vector<byte> tx_buf(TX_SIZE, 0);

    MqttClient client;
    MqttNet net;
    FuzzNet fn;
    fn.data = stream;
    fn.size = stream_size;
    fn.pos = 0;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &fn;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), TX_SIZE,
                             rx_buf.data(), RX_SIZE,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* A couple of topic strings for subscribe/unsubscribe encode steps. */
    const char* topic0 = "a/b";
    const char* topic1 = "c/d/e";

    switch (mode % 5) {
        case 0: {
            /* The crash path: Unsubscribe -> WaitType -> HandlePacket ->
             * DecodePacket(UNSUBSCRIBE_ACK). */
            MqttUnsubscribe unsub;
            MqttTopic topics[2];
            memset(&unsub, 0, sizeof(unsub));
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = topic0;
            topics[1].topic_filter = topic1;
            unsub.packet_id = (word16)((stream_size > 1)
                                ? (stream[0] | (stream[1] << 8)) : 1);
            if (unsub.packet_id == 0) unsub.packet_id = 1;
            unsub.topic_count = 2;
            unsub.topics = topics;
            unsub.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Unsubscribe(&client, &unsub);
            break;
        }
        case 1: {
            /* Sibling route: Subscribe -> WaitType -> DecodePacket(SUBSCRIBE_ACK). */
            MqttSubscribe sub;
            MqttTopic topics[2];
            memset(&sub, 0, sizeof(sub));
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = topic0;
            topics[0].qos = MQTT_QOS_1;
            topics[1].topic_filter = topic1;
            topics[1].qos = MQTT_QOS_2;
            sub.packet_id = (word16)((stream_size > 1)
                                ? (stream[0] | (stream[1] << 8)) : 1);
            if (sub.packet_id == 0) sub.packet_id = 1;
            sub.topic_count = 2;
            sub.topics = topics;
            sub.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Subscribe(&client, &sub);
            break;
        }
        case 2: {
            /* Sibling route: Ping -> WaitType -> DecodePacket(PING_RESP). */
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            ping.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Ping_ex(&client, &ping);
            break;
        }
        case 3: {
            /* Sibling route: generic message wait decodes any packet type
             * directly from the wire into a union object. */
            MqttObject obj;
            memset(&obj, 0, sizeof(obj));
            (void)MqttClient_WaitMessage_ex(&client, &obj, 1000);
            break;
        }
        case 4: {
#ifdef WOLFMQTT_V5
            /* Sibling route: Auth -> WaitType -> DecodePacket(AUTH). */
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            auth.stat = MQTT_MSG_BEGIN;
            auth.reason_code = MQTT_REASON_CONT_AUTH;
            (void)MqttClient_Auth(&client, &auth);
#else
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            ping.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Ping_ex(&client, &ping);
#endif
            break;
        }
    }

    /* Re-entrant use: feed the same stream state through a second wait to
     * exercise repeated decode on partially-consumed buffers. */
    if ((mode & 0x80) && fn.pos < fn.size) {
        MqttObject obj;
        memset(&obj, 0, sizeof(obj));
        (void)MqttClient_WaitMessage_ex(&client, &obj, 1000);
    }

    return 0;
}
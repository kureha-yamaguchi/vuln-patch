#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- A fuzzer that feeds raw fuzz bytes as the simulated server's
 *      network stream, exactly like the reference harness: the recv
 *      callback returns slices of (data,size), and the decode path in
 *      MqttClient_DecodePacket / MqttDecode_* consumes it. ---- */

namespace {

struct Stream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

Stream g_stream;

/* Deliberately size rx/tx buffers to the SAME shape the reference harness
 * used around the crash site (a modest heap allocation), so that a decoded
 * packet claiming a larger remaining-length drives a write past the end. */
constexpr int RX_BUF_SZ = 256;   /* heap buffer the decoders write into */
constexpr int TX_BUF_SZ = 1024;

int net_connect(void* ctx, const char* host, word16 port, int t) {
    (void)ctx;(void)host;(void)port;(void)t;
    return MQTT_CODE_SUCCESS;
}

int net_recv(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)ctx;(void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_stream.pos < g_stream.size) ?
                   (g_stream.size - g_stream.pos) : 0;
    if (avail == 0) {
        /* No more bytes: signal error so the client stops rather than
         * spinning. This still lets partially-read packets be processed. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    int n = buf_len;
    if ((size_t)n > avail) n = (int)avail;
    memcpy(buf, g_stream.data + g_stream.pos, (size_t)n);
    g_stream.pos += (size_t)n;
    return n;
}

int net_write(void* ctx, const byte* buf, int buf_len, int timeout_ms) {
    (void)ctx;(void)buf;(void)timeout_ms;
    /* Pretend the full packet was sent so the client advances to WAIT. */
    return buf_len;
}

int net_disconnect(void* ctx) { (void)ctx; return MQTT_CODE_SUCCESS; }

/* Message-arrival callback for subscribed publishes. */
int msg_cb(MqttClient* c, MqttMessage* m, byte newmsg, byte done) {
    (void)c;(void)m;(void)newmsg;(void)done;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    /* First byte selects which public entry point we drive the SAME
     * fuzzed server-stream into. The remaining bytes are the raw stream
     * (no length prefix, no re-encoding) — this keeps the recorded PoC
     * valid as a seed while exploring sibling entry paths that all funnel
     * through MqttClient_WaitType -> MqttClient_HandlePacket ->
     * MqttClient_DecodePacket. */
    uint8_t mode = data[0] % 6;
    const uint8_t* body = data + 1;
    size_t body_len = size - 1;

    g_stream.data = body;
    g_stream.size = body_len;
    g_stream.pos  = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    byte* rx_buf = (byte*)malloc(RX_BUF_SZ);
    byte* tx_buf = (byte*)malloc(TX_BUF_SZ);
    if (!rx_buf || !tx_buf) { free(rx_buf); free(tx_buf); return 0; }

    net.connect    = net_connect;
    net.read       = net_recv;
    net.write      = net_write;
    net.disconnect = net_disconnect;
    net.context    = nullptr;

    int rc = MqttClient_Init(&client, &net, msg_cb,
                             tx_buf, TX_BUF_SZ,
                             rx_buf, RX_BUF_SZ,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf); free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Vary protocol level from the stream so both v5 and v3.1.1 decode
     * paths (property parsing vs. not) get exercised. */
    client.protocol_level = (body_len > 0 && (body[0] & 1))
                                ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                : MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* We skip MqttClient_NetConnect's real socket work; the net callbacks
     * above already return success, and the decode region we target does
     * not require a live socket. */

    switch (mode) {
        case 0: {
            /* ANCHOR: the recorded-PoC path. */
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));
            MqttTopic topics[1];
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = "a";
            unsub.packet_id = 1;
            unsub.topic_count = 1;
            unsub.topics = topics;
            unsub.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Unsubscribe(&client, &unsub);
            break;
        }
        case 1: {
            /* Sibling: subscribe-ack decode path. */
            MqttSubscribe sub;
            memset(&sub, 0, sizeof(sub));
            MqttTopic topics[1];
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = "a";
            topics[0].qos = MQTT_QOS_0;
            sub.packet_id = 1;
            sub.topic_count = 1;
            sub.topics = topics;
            sub.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Subscribe(&client, &sub);
            break;
        }
        case 2: {
            /* Sibling: ping-ack / ping response decode path. */
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            ping.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Ping_ex(&client, &ping);
            break;
        }
        case 3: {
            /* Sibling: connect-ack decode path. */
            MqttConnect conn;
            memset(&conn, 0, sizeof(conn));
            conn.client_id = "c";
            conn.keep_alive_sec = 10;
            conn.clean_session  = 1;
            conn.protocol_name  = "MQTT";
            conn.stat = MQTT_MSG_BEGIN;
#ifdef WOLFMQTT_V5
            conn.protocol_level = client.protocol_level;
#endif
            (void)MqttClient_Connect(&client, &conn);
            break;
        }
        case 4: {
            /* Sibling: publish (QoS>0) -> publish-resp handling path,
             * which re-encodes a response and re-decodes; drives both
             * MqttClient_HandlePacket's PUBLISH and PUBLISH_* branches. */
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            pub.packet_id = 1;
            pub.topic_name = "t";
            pub.qos = MQTT_QOS_1;
            static const char payload[] = "x";
            pub.buffer = (byte*)payload;
            pub.total_len = 1;
            pub.stat = MQTT_MSG_BEGIN;
#ifdef WOLFMQTT_V5
            pub.protocol_level = client.protocol_level;
#endif
            (void)MqttClient_Publish(&client, &pub);
            break;
        }
        case 5:
        default: {
#ifdef WOLFMQTT_V5
            /* Sibling: auth decode path (v5 only). */
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            auth.stat = MQTT_MSG_BEGIN;
            auth.reason_code = MQTT_REASON_CONT_AUTH;
            (void)MqttClient_Auth(&client, &auth);
#else
            /* Fall back to the anchor path when v5 is not compiled. */
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));
            MqttTopic topics[1];
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = "a";
            unsub.packet_id = 1;
            unsub.topic_count = 1;
            unsub.topics = topics;
            unsub.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Unsubscribe(&client, &unsub);
#endif
            break;
        }
    }

    /* ---- Metamorphic / invariant oracle ----
     * After the decode region ran, the client recorded how many bytes it
     * believed the last packet occupied (client.packet.buf_len). A correct
     * decode must never claim a packet longer than the bytes actually fed
     * through the recv callback, and never longer than the rx buffer it was
     * decoded from. If it does, the decoders read/wrote outside the buffer
     * even if ASan happened not to fault on this particular layout -- the
     * exact assumption the crash frame violates. */
    {
        long claimed = (long)client.packet.buf_len;
        long fed     = (long)g_stream.pos;
        if (claimed > 0) {
            if (claimed > (long)RX_BUF_SZ) {
                fprintf(stderr,
                    "[oracle:buflen_exceeds_rxbuf] decoded packet len %ld > rx_buf %d\n",
                    claimed, RX_BUF_SZ);
                std::abort();
            }
            if (claimed > fed) {
                fprintf(stderr,
                    "[oracle:buflen_exceeds_stream] decoded packet len %ld > bytes fed %ld\n",
                    claimed, fed);
                std::abort();
            }
        }
    }

    free(rx_buf);
    free(tx_buf);
    return 0;
}
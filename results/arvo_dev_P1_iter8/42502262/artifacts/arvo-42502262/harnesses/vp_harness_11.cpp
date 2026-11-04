#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

/* ---- byte-stream feeder: serves fuzz bytes as the socket recv stream ----
 * This mirrors the reference harness, whose mqtt_recv callback feeds fuzz
 * bytes into MqttPacket_Read -> MqttClient_DecodePacket. We keep that exact
 * mapping so the recorded PoC drives the same decode path, then diverge by
 * driving it through MqttClient_Unsubscribe / MqttClient_Connect (new public
 * entry points) so MqttDecode_Props (H6) is reached under WOLFMQTT_V5. */

namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FeedState g_feed;

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_feed.pos < g_feed.size) ? (g_feed.size - g_feed.pos) : 0;
    if (avail == 0) {
        /* no more data: signal error so the client stops cleanly */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend the whole packet was written */
    return buf_len;
}

int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    /* ---- carve a couple of controlling selector bytes, then hand the REST
     * of the buffer verbatim to the API as the recv stream (same mapping as
     * the reference harness: fuzz bytes ARE the network bytes). ---- */
    const uint8_t sel = data[0];          /* which public entry route */
    const uint8_t proto = data[1];        /* protocol level (V5 trust path) */
    /* bytes [2..] become the socket stream */

    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos  = 2;                       /* skip selector bytes */

    /* Buffers owned by us; the library writes decoded data into rx_buf.
     * We deliberately size them generously but let the WIRE declared lengths
     * (which the fuzzer controls, in the stream) drive the trusted-length
     * overflow that H6 is about. */
    static std::vector<uint8_t> tx_buf;
    static std::vector<uint8_t> rx_buf;
    if (tx_buf.empty()) tx_buf.resize(1024);
    if (rx_buf.empty()) rx_buf.resize(1024);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &client;

    int rc = 0;
    try {
        rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), (int)tx_buf.size(),
                             rx_buf.data(), (int)rx_buf.size(),
                             1000 /* cmd_timeout_ms */);
        if (rc != MQTT_CODE_SUCCESS) {
            return 0;
        }
    } catch (...) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Drive the V5 property-trust path: select a non-zero protocol level so
     * DecodePacket sets protocol_level and the branch calls MqttDecode_Props.
     * The fuzzer owns the wire property-length bytes in the recv stream. */
    client.protocol_level = (byte)((proto % 2) ? MQTT_CONNECT_PROTOCOL_LEVEL
                                               : (byte)5);
#else
    (void)proto;
#endif

    /* ---- Route selection: NEW public entry points (Unsubscribe / Connect /
     * Auth / Subscribe) none of the accepted harnesses call. Each one encodes
     * a request (which our write callback swallows) then WaitType->DecodePacket
     * parses OUR fuzz-controlled stream, reaching MqttDecode_Props for V5. ---- */
    try {
        switch (sel % 4) {
            case 0: {
                /* UNSUBSCRIBE: the PoC's own entry point, reached as a real
                 * public call (not yet exercised by the set). */
                MqttUnsubscribe unsub;
                MqttTopic topics[1];
                memset(&unsub, 0, sizeof(unsub));
                memset(topics, 0, sizeof(topics));
                topics[0].topic_filter = "a";
                unsub.packet_id = 1;
                unsub.topic_count = 1;
                unsub.topics = topics;
                rc = MqttClient_Unsubscribe(&client, &unsub);
            #ifdef WOLFMQTT_V5
                if (unsub.ack.props != NULL) {
                    MqttClient_PropsFree(unsub.ack.props);
                }
            #endif
                break;
            }
            case 1: {
                /* SUBSCRIBE: sibling ack path, SubscribeAck + props. */
                MqttSubscribe sub;
                MqttTopic topics[1];
                memset(&sub, 0, sizeof(sub));
                memset(topics, 0, sizeof(topics));
                topics[0].topic_filter = "a";
                topics[0].qos = MQTT_QOS_0;
                sub.packet_id = 1;
                sub.topic_count = 1;
                sub.topics = topics;
                rc = MqttClient_Subscribe(&client, &sub);
            #ifdef WOLFMQTT_V5
                if (sub.ack.props != NULL) {
                    MqttClient_PropsFree(sub.ack.props);
                }
            #endif
                break;
            }
            case 2: {
                /* CONNECT: ConnectAck branch -> MqttDecode_ConnectAck ->
                 * MqttDecode_Props. A fresh public route into the region. */
                MqttConnect conn;
                memset(&conn, 0, sizeof(conn));
                conn.keep_alive_sec = 60;
                conn.clean_session = 1;
                conn.client_id = "c";
            #ifdef WOLFMQTT_V5
                conn.protocol_level = client.protocol_level;
            #endif
                rc = MqttClient_Connect(&client, &conn);
            #ifdef WOLFMQTT_V5
                if (conn.ack.props != NULL) {
                    MqttClient_PropsFree(conn.ack.props);
                }
            #endif
                break;
            }
            default: {
            #ifdef WOLFMQTT_V5
                /* AUTH: a V5-only public entry point (MqttClient_Auth) that
                 * routes WaitType->DecodePacket->MqttDecode_Auth->Props. */
                MqttAuth auth;
                memset(&auth, 0, sizeof(auth));
                auth.reason_code = MQTT_REASON_CONT_AUTH;
                rc = MqttClient_Auth(&client, &auth);
                if (auth.props != NULL) {
                    MqttClient_PropsFree(auth.props);
                }
            #else
                /* Non-V5 build: fall back to Unsubscribe route. */
                MqttUnsubscribe unsub;
                MqttTopic topics[1];
                memset(&unsub, 0, sizeof(unsub));
                memset(topics, 0, sizeof(topics));
                topics[0].topic_filter = "a";
                unsub.packet_id = 1;
                unsub.topic_count = 1;
                unsub.topics = topics;
                rc = MqttClient_Unsubscribe(&client, &unsub);
            #endif
                break;
            }
        }
    } catch (...) {
        return 0;
    }

    (void)rc;
    return 0;
}
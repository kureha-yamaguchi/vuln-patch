#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow originally observed at
 * MqttClient_DecodePacket (src/mqtt_client.c:355), reached through
 * MqttClient_Unsubscribe -> MqttClient_WaitType -> MqttClient_HandlePacket ->
 * MqttClient_DecodePacket.
 *
 * ROOT CAUSE (as told by the crash report): the recorded PoC allocated an
 * rx_buf of a given size (the "memory involved was allocated at
 * unsubscribe():276"), MqttPacket_Read returned a length, that length was
 * stored into client->packet.buf_len, and then MqttClient_DecodePacket wrote
 * decoded bytes past the end of that buffer.  The faulting assumption is that
 * the number of bytes the fixed-header "remaining length" field claims is
 * bounded by the buffer handed to the decoder -- when a short / tiny rx_buf is
 * paired with a packet whose decode-specific routine writes based on the
 * claimed length, the write runs off the end.
 *
 * The existing harnesses already drive Unsubscribe / Ping / WaitType /
 * DecodePacket and found crashes in MqttDecode_Vbi and stack-reuse in
 * DecodePacket.  To add evidence we:
 *   - keep the same bytes->rx_buffer mapping (recv() feeds the fuzz bytes
 *     straight into the client rx path, as the reference harness does), so the
 *     recorded PoC stays a valid seed;
 *   - open a DIFFERENT route into the same touched region: instead of
 *     Unsubscribe, we drive Subscribe / Publish / Connect / Auth, whose
 *     WaitType calls land in the SAME MqttClient_HandlePacket / DecodePacket
 *     switch arms (SUBSCRIBE_ACK, PUBLISH, PUBLISH_*, CONNECT_ACK, AUTH) that
 *     were never exercised by the Unsubscribe path;
 *   - deliberately vary the rx buffer size (small, exact, generous) so the
 *     "claimed length vs allocated length" relationship is stressed, which is
 *     exactly the root-cause invariant.
 */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t         size;
    size_t         off;      /* read cursor into the payload */
};

static FuzzState g_state;

/* Network callbacks -- the client treats these as a socket.  recv() serves the
 * fuzz payload byte-stream; that is the SAME bytes-to-API mapping the reference
 * harness uses (it forwards into fuzzer->recv()). */
static int mqtt_connect_cb(void* ctx, const char* host, word16 port,
                           int timeout_ms) {
    (void)ctx; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_state.off < g_state.size) ? (g_state.size - g_state.off)
                                                : 0;
    if (avail == 0) {
        /* no more data: signal error so the read path unwinds rather than
         * spinning */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_state.data + g_state.off, n);
    g_state.off += n;
    return (int)n;
}

static int mqtt_write_cb(void* ctx, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)ctx; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded so the code advances to the WAIT/READ
     * states where DecodePacket runs. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* carve a byte */
static uint8_t take_u8(void) {
    if (g_state.off >= g_state.size) return 0;
    return g_state.data[g_state.off++];
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    /* First bytes select the route-in and the rx buffer sizing; the rest is the
     * network byte-stream (what the vulnerable PoC actually drove). */
    uint8_t route     = data[0] % 6;
    /* rx buffer size: vary it to stress the "claimed length vs allocated"
     * invariant.  Keep it small-ish to make overflow observable. */
    uint8_t szsel     = data[1];
    uint8_t protolvl  = (data[2] % 2) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                      : MQTT_CONNECT_PROTOCOL_LEVEL_4;

    /* Payload begins after the 3 control bytes. */
    g_state.data = data + 3;
    g_state.size = size - 3;
    g_state.off  = 0;

    /* Buffer sizes: a spread, with a floor that still allows a minimal header. */
    static const int szchoices[] = { MQTT_PACKET_HEADER_MIN_SIZE, 4, 8, 16, 32,
                                     64, 128, 256, 512, 1024 };
    int rx_size = szchoices[szsel % (sizeof(szchoices) / sizeof(szchoices[0]))];
    int tx_size = 1024;

    /* Allocate exactly the amount we tell the client about: this mirrors the
     * PoC allocation at unsubscribe():276 -- the decoder must not write past
     * these bounds regardless of what the fixed-header length claims. */
    byte* rx_buf = (byte*)malloc((size_t)rx_size);
    byte* tx_buf = (byte*)malloc((size_t)tx_size);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf); free(tx_buf);
        return 0;
    }

    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = mqtt_connect_cb;
    net.read       = mqtt_recv_cb;
    net.write      = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context    = &client;

    int rc = MqttClient_Init(&client, &net, /*msgCb*/ nullptr,
                             tx_buf, tx_size, rx_buf, rx_size,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf); free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = protolvl;
#else
    (void)protolvl;
#endif

    word16 packet_id = ((word16)take_u8() << 8) | take_u8();
    if (packet_id == 0) packet_id = 1;

    /*
     * Route into the touched region through a DIFFERENT public entry than the
     * recorded crash (which used Unsubscribe).  Each of these funnels into
     * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket,
     * exercising switch arms the Unsubscribe path never reaches.
     */
    switch (route) {
        case 0: {
            /* SUBSCRIBE: WaitType on SUBSCRIBE_ACK -> MqttDecode_SubscribeAck */
            MqttSubscribe sub;
            MqttTopic     topic;
            memset(&sub, 0, sizeof(sub));
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = "a";
            topic.qos = MQTT_QOS_0;
            sub.packet_id  = packet_id;
            sub.topic_count = 1;
            sub.topics      = &topic;
            (void)MqttClient_Subscribe(&client, &sub);
            break;
        }
        case 1: {
            /* PUBLISH (receive path): WaitType on PUBLISH -> MqttDecode_Publish
             * then ReadPayload / EncodePublishResp. */
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            pub.packet_id    = packet_id;
            pub.topic_name   = "a";
            pub.qos          = MQTT_QOS_1;
            (void)MqttClient_Publish(&client, &pub);
            break;
        }
        case 2: {
            /* CONNECT: WaitType on CONNECT_ACK -> MqttDecode_ConnectAck */
            MqttConnect conn;
            memset(&conn, 0, sizeof(conn));
            conn.keep_alive_sec = 60;
            conn.clean_session  = 1;
            conn.client_id      = "c";
#ifdef WOLFMQTT_V5
            conn.protocol_level = protolvl;
#endif
            (void)MqttClient_Connect(&client, &conn);
            break;
        }
        case 3: {
            /* UNSUBSCRIBE: the original crash path, but with varied rx buffer
             * size -- re-anchors the PoC and stresses the length invariant. */
            MqttUnsubscribe unsub;
            MqttTopic       topic;
            memset(&unsub, 0, sizeof(unsub));
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = "a";
            unsub.packet_id   = packet_id;
            unsub.topic_count = 1;
            unsub.topics      = &topic;
            (void)MqttClient_Unsubscribe(&client, &unsub);
            break;
        }
        case 4: {
            /* PING: WaitType on PINGRESP -> MqttDecode_Ping */
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            (void)MqttClient_Ping_ex(&client, &ping);
            break;
        }
        case 5: {
#ifdef WOLFMQTT_V5
            /* AUTH: WaitType on AUTH -> MqttDecode_Auth */
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            auth.reason_code = MQTT_REASON_CONT_AUTH;
            (void)MqttClient_Auth(&client, &auth);
#else
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            (void)MqttClient_Ping_ex(&client, &ping);
#endif
            break;
        }
        default:
            break;
    }

    /*
     * ORACLE (relation true of any correct implementation):
     * MqttClient_DecodePacket / MqttPacket_Read must never report a consumed /
     * decoded length larger than the rx buffer the client was told it owns.
     * If buf_len exceeds rx_buf_len, a later decode write would run off the end
     * -- which is precisely the root cause of the reported heap overflow.  No
     * sanitizer flags this unless the overflowing write actually executes on a
     * heap buffer; catching it here exposes a fix that merely narrowed the PoC
     * rather than enforcing the bound.
     */
    if (client.packet.buf_len > (word32)client.rx_buf_len) {
        fprintf(stderr,
                "[oracle:rxlen-overrun] decoded/consumed length %u exceeds "
                "rx_buf_len %d\n",
                (unsigned)client.packet.buf_len, client.rx_buf_len);
        std::abort();
    }

    MqttClient_DeInit(&client);
    free(rx_buf);
    free(tx_buf);
    return 0;
}
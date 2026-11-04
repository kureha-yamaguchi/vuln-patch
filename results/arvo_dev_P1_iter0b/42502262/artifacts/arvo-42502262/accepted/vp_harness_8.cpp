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
 * Sibling-bug harness for the heap-buffer-overflow originally seen in
 * MqttClient_DecodePacket (reached via MqttClient_Unsubscribe ->
 * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket).
 *
 * Root cause: DecodePacket/HandlePacket trust that the number of bytes
 * returned by MqttPacket_Read (-> client->packet.buf_len) describes a buffer
 * whose contents are internally consistent with the MQTT fixed-header
 * "remaining length" field.  The individual MqttDecode_* routines walk the
 * header-declared lengths without re-checking them against the real rx_len,
 * so a packet whose declared sub-lengths exceed what was actually read drives
 * an out-of-bounds access.  The reference PoC did this through the
 * Unsubscribe path (UNSUBSCRIBE_ACK decode).
 *
 * The already-covered harnesses hit this via Unsubscribe/Ping and via the
 * Vbi/Props depth-2 helpers.  To add evidence about SIBLING entry paths that
 * the fix (if any) may not have hardened, this harness drives the SAME parsed
 * rx buffer through the OTHER route-in entry points that all funnel into
 * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket:
 *   - MqttClient_Subscribe           (SUBSCRIBE_ACK  decode)
 *   - MqttClient_Publish_ex          (PUBLISH        decode + ReadPayload)
 *   - MqttClient_Connect             (CONNECT_ACK    decode)
 *   - MqttClient_Auth                (AUTH           decode)
 *
 * The bytes-to-API mapping is kept identical to the reference harness: the
 * fuzz input is fed verbatim as the "network" byte stream that MqttPacket_Read
 * pulls from, so the recorded PoC remains a valid seed.
 */

namespace {

/* ---- fuzz-driven fake network -------------------------------------------- */

struct FakeNet {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FakeNet g_net;

static int fake_connect(void* ctx, const char* host, word16 port, int t) {
    (void)ctx; (void)host; (void)port; (void)t;
    return MQTT_CODE_SUCCESS;
}

static int fake_recv(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    if (g_net.pos >= g_net.size) {
        /* nothing left: signal error so WaitType loops terminate */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_net.size - g_net.pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_net.data + g_net.pos, n);
    g_net.pos += n;
    return (int)n;
}

static int fake_write(void* ctx, const byte* buf, int buf_len, int t) {
    (void)ctx; (void)buf; (void)t;
    /* Pretend everything was written so send paths advance to the wait. */
    return buf_len;
}

static int fake_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* ---- buffers ------------------------------------------------------------- */

#define RX_BUF_SZ 1024
#define TX_BUF_SZ 1024

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    /* First byte selects which public entry path we drive the parsed
     * rx buffer through.  The remaining bytes ARE the network stream,
     * fed verbatim (same mapping as the reference harness, which pours
     * the fuzz input straight into recv()).  Keeping the PoC's leading
     * bytes available to the parser preserves it as a valid seed. */
    uint8_t mode = data[0];

    g_net.data = data;        /* feed the whole blob; parser skips/consumes */
    g_net.size = size;
    g_net.pos  = 0;

    /* allocate rx/tx buffers; the original overflow wrote past such a
     * heap buffer (the PoC's allocation site was a malloc in unsubscribe). */
    byte* rx_buf = (byte*)malloc(RX_BUF_SZ);
    byte* tx_buf = (byte*)malloc(TX_BUF_SZ);
    if (!rx_buf || !tx_buf) { free(rx_buf); free(tx_buf); return 0; }

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fake_connect;
    net.read       = fake_recv;
    net.write      = fake_write;
    net.disconnect = fake_disconnect;
    net.context    = &g_net;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, TX_BUF_SZ,
                             rx_buf, RX_BUF_SZ,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* A topic string used by subscribe/unsubscribe/publish paths. */
    static const char* topic_name = "a/b";

    switch (mode % 6) {

        case 0: {
            /* UNSUBSCRIBE_ACK path - the original crash entry. We still
             * exercise it (with mutated stream) as the anchor. */
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));
            MqttTopic topics[1];
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = topic_name;
            topics[0].qos = MQTT_QOS_0;
            unsub.packet_id   = 1;
            unsub.topic_count = 1;
            unsub.topics      = topics;
            (void)MqttClient_Unsubscribe(&client, &unsub);
            break;
        }

        case 1: {
            /* SUBSCRIBE_ACK path -> MqttDecode_SubscribeAck. Sibling
             * entry: same WaitType/HandlePacket/DecodePacket chain. */
            MqttSubscribe sub;
            memset(&sub, 0, sizeof(sub));
            MqttTopic topics[1];
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = topic_name;
            topics[0].qos = MQTT_QOS_1;
            sub.packet_id   = 2;
            sub.topic_count = 1;
            sub.topics      = topics;
            (void)MqttClient_Subscribe(&client, &sub);
            break;
        }

        case 2: {
            /* PUBLISH path -> MqttDecode_Publish + Publish_ReadPayload.
             * Distinct innermost decode routine from the covered ones. */
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            pub.packet_id    = 3;
            pub.topic_name   = topic_name;
            pub.topic_name_len = (word16)strlen(topic_name);
            pub.qos          = MQTT_QOS_1;
            pub.total_len    = 2;
            static byte payload[2] = { 'x', 'y' };
            pub.buffer       = payload;
            pub.buffer_len   = sizeof(payload);
            pub.buffer_pos   = 0;
            (void)MqttClient_Publish_ex(&client, &pub, NULL);
            break;
        }

        case 3: {
            /* CONNECT_ACK path -> MqttDecode_ConnectAck. */
            MqttConnect conn;
            memset(&conn, 0, sizeof(conn));
            conn.keep_alive_sec = 60;
            conn.clean_session  = 1;
            conn.client_id      = "fuzz";
#ifdef WOLFMQTT_V5
            conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            (void)MqttClient_Connect(&client, &conn);
            break;
        }

#ifdef WOLFMQTT_V5
        case 4: {
            /* AUTH path -> MqttDecode_Auth. */
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            auth.reason_code = MQTT_REASON_CONT_AUTH;
            (void)MqttClient_Auth(&client, &auth);
            break;
        }
#endif

        default: {
            /* PING path -> MqttDecode_Ping (PINGRESP wait). */
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            (void)MqttClient_Ping_ex(&client, &ping);
            break;
        }
    }

    /* ---- Metamorphic / consistency oracle --------------------------------
     * The root cause is that the decode layer trusts the fixed-header
     * "remaining length" over the number of bytes actually available in
     * rx_buf.  After any decode, the client bookkeeping must satisfy an
     * invariant that holds for ANY correct implementation:
     *   client.packet.buf_len <= client.rx_buf_len
     * If MqttPacket_Read / DecodePacket recorded a consumed length larger
     * than the backing buffer, that is exactly the condition under which the
     * observed WRITE-past-end becomes possible, and it is a defect even when
     * ASan did not happen to trip on this particular input. */
    if ((word32)client.packet.buf_len > (word32)client.rx_buf_len) {
        fprintf(stderr,
                "[oracle:bufcap] packet.buf_len=%d exceeds rx_buf_len=%d\n",
                client.packet.buf_len, client.rx_buf_len);
        std::abort();
    }

    MqttClient_DeInit(&client);
    free(rx_buf);
    free(tx_buf);
    return 0;
}
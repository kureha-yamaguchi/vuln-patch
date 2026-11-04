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
 * MqttClient_DecodePacket (reached via MqttClient_WaitType ->
 * MqttClient_HandlePacket -> MqttClient_DecodePacket).
 *
 * ROOT CAUSE as read from the crash report:
 *   - The caller (fuzzer::unsubscribe) allocates an rx_buf sized from the
 *     fuzz input (alloc at fuzzer.cpp:276).
 *   - MqttPacket_Read captures a packet length (client->packet.buf_len) that
 *     is then used by MqttClient_DecodePacket / the per-type MqttDecode_*
 *     routines to walk the buffer.  The decode routines trust the remaining
 *     length / internal string-length fields from the wire and can WRITE past
 *     the end of the (short) rx_buf that was actually allocated.
 *   - A WRITE of size 1 overflows the heap buffer whose extent came from the
 *     network transport, not from the decoder's own bounds.
 *
 * A sibling bug is any OTHER public entry point whose MqttClient_WaitType ->
 * MqttClient_DecodePacket chain decodes an attacker-shaped reply packet into
 * the same under-sized rx_buf.  So this harness drives the parsed fuzz bytes
 * through *every* response-waiting public API: Connect, Subscribe,
 * Unsubscribe (the anchor), Publish, Ping, Auth.
 *
 * The transport recv() feeds the raw fuzz bytes straight back to the client,
 * exactly like the reference harness: no re-encoding, no length prefix.
 */

/* ---- transport-feeding state shared with the recv callback ---- */
namespace {

struct FeedState {
    const uint8_t* data;
    size_t         size;
    size_t         pos;
};

FeedState g_feed = { nullptr, 0, 0 };

int mqtt_connect_cb(void* context, const char* host, word16 port,
                    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

/* Feed the raw fuzz bytes to the client as if they came off the wire.
 * This mirrors fuzzer.cpp's mqtt_recv -> fuzzer->recv(): pass the bytes
 * through untouched so the recorded PoC remains a valid seed. */
int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) {
        return 0;
    }
    size_t remaining = (g_feed.pos <= g_feed.size)
                           ? (g_feed.size - g_feed.pos) : 0;
    if (remaining == 0) {
        /* Nothing left: report EOF/error so the read loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) {
        n = remaining;
    }
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

int mqtt_write_cb(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written so encode paths proceed into the
     * wait/decode logic. */
    return buf_len;
}

int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need a couple of bytes for selection + a minimal packet header. */
    if (size < 4) {
        return 0;
    }

    /* First byte selects which public response-waiting entry point to drive.
     * The remainder is the "wire" payload fed back through recv(), untouched. */
    const uint8_t mode = data[0] % 6;

    g_feed.data = data + 1;
    g_feed.size = size - 1;
    g_feed.pos  = 0;

    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = mqtt_connect_cb;
    net.read       = mqtt_recv_cb;
    net.write      = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context    = &client;

    /* Deliberately mirror the root-cause condition: the rx buffer extent is
     * derived from the (fuzz-controlled) remaining input size, so a decoder
     * that trusts wire-supplied lengths can write past it.  Keep the tx buffer
     * generously sized so encode paths succeed and we reach the wait/decode. */
    size_t rx_size = g_feed.size;
    if (rx_size < MQTT_PACKET_HEADER_MIN_SIZE) {
        rx_size = MQTT_PACKET_HEADER_MIN_SIZE;
    }
    const size_t tx_size = 4096;

    byte* rx_buf = (byte*)malloc(rx_size);
    byte* tx_buf = (byte*)malloc(tx_size);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, /*msgCb*/ nullptr,
                             tx_buf, (int)tx_size,
                             rx_buf, (int)rx_size,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Buffers for string fields that the various encoders reference. */
    const char topic_str[] = "a/b";
    const char client_id[] = "fuzz";

    switch (mode) {
        case 0: {
            /* MqttClient_Connect -> waits for CONNECT_ACK -> DecodePacket */
            MqttConnect mc;
            memset(&mc, 0, sizeof(mc));
            mc.keep_alive_sec = 60;
            mc.clean_session  = 1;
            mc.client_id      = client_id;
#ifdef WOLFMQTT_V5
            mc.protocol_level = client.protocol_level;
#endif
            MqttClient_Connect(&client, &mc);
            break;
        }
        case 1: {
            /* MqttClient_Subscribe -> waits for SUBSCRIBE_ACK */
            MqttSubscribe sub;
            MqttTopic     topic;
            memset(&sub, 0, sizeof(sub));
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = topic_str;
            topic.qos          = MQTT_QOS_0;
            sub.packet_id      = 1;
            sub.topic_count    = 1;
            sub.topics         = &topic;
            MqttClient_Subscribe(&client, &sub);
            break;
        }
        case 2: {
            /* THE ANCHOR: MqttClient_Unsubscribe -> waits for UNSUBSCRIBE_ACK
             * -> MqttClient_WaitType -> HandlePacket -> DecodePacket */
            MqttUnsubscribe unsub;
            MqttTopic       topic;
            memset(&unsub, 0, sizeof(unsub));
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = topic_str;
            topic.qos          = MQTT_QOS_0;
            unsub.packet_id    = 1;
            unsub.topic_count  = 1;
            unsub.topics       = &topic;
            MqttClient_Unsubscribe(&client, &unsub);
            break;
        }
        case 3: {
            /* MqttClient_Publish_ex at QoS>0 -> waits for PUBLISH_ACK/REC */
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            pub.packet_id    = 1;
            pub.qos          = MQTT_QOS_1;
            pub.topic_name   = topic_str;
            pub.total_len    = 0;
            pub.buffer       = nullptr;
            pub.buffer_len   = 0;
#ifdef WOLFMQTT_V5
            pub.protocol_level = client.protocol_level;
#endif
            MqttClient_Publish(&client, &pub);
            break;
        }
        case 4: {
            /* MqttClient_Ping_ex -> waits for PING_RESP */
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            MqttClient_Ping_ex(&client, &ping);
            break;
        }
        case 5: {
#ifdef WOLFMQTT_V5
            /* MqttClient_Auth -> waits for AUTH */
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            auth.reason_code = MQTT_REASON_CONT_AUTH;
            MqttClient_Auth(&client, &auth);
#else
            /* Fall back to the anchor path when V5 is not compiled in. */
            MqttUnsubscribe unsub;
            MqttTopic       topic;
            memset(&unsub, 0, sizeof(unsub));
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = topic_str;
            topic.qos          = MQTT_QOS_0;
            unsub.packet_id    = 1;
            unsub.topic_count  = 1;
            unsub.topics       = &topic;
            MqttClient_Unsubscribe(&client, &unsub);
#endif
            break;
        }
        default:
            break;
    }

    /* Tear down; MqttClient_DeInit may touch internal lists. */
    MqttClient_DeInit(&client);

    free(rx_buf);
    free(tx_buf);
    return 0;
}
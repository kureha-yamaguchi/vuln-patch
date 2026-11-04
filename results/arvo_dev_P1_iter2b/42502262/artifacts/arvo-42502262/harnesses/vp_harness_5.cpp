#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* A linear feeder: the recv callback hands out the fuzz input sequentially,
 * exactly as the reference harness does (bytes -> recv buffer, no re-encoding,
 * no length prefix). This is what makes the recorded PoC a valid seed. */
namespace {

struct Feeder {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static Feeder g_feed;

/* recv: copy up to buf_len bytes out of the remaining fuzz input */
static int fz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = (g_feed.pos < g_feed.size) ? (g_feed.size - g_feed.pos) : 0;
    if (remain == 0) {
        /* No more bytes: signal error so WaitType unwinds rather than spinning */
        return MQTT_CODE_ERROR_NETWORK;
    }
    int n = buf_len;
    if ((size_t)n > remain) n = (int)remain;
    memcpy(buf, g_feed.data + g_feed.pos, (size_t)n);
    g_feed.pos += (size_t)n;
    return n;
}

static int fz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* Pretend the full write succeeded so encode/write paths proceed. */
    return buf_len;
}

static int fz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4) return 0;

    /* ---- carve a small control prefix, leave the rest as the wire stream ---- */
    /* We deliberately use the WHOLE input as the recv stream (like the reference
     * harness feeds (data,size) to the API). A couple of leading bytes only
     * select packet-id / topic count; they remain part of the stream too so the
     * byte->recv mapping of the PoC is preserved. */

    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos  = 0;

    /* Buffers for the client */
    const int TXSZ = 1024;
    const int RXSZ = 1024;
    byte* tx_buf = (byte*)malloc(TXSZ);
    byte* rx_buf = (byte*)malloc(RXSZ);
    if (!tx_buf || !rx_buf) { free(tx_buf); free(rx_buf); return 0; }
    memset(tx_buf, 0, TXSZ);
    memset(rx_buf, 0, RXSZ);

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect    = fz_connect;
    net.read       = fz_recv;
    net.write      = fz_write;
    net.disconnect = fz_disconnect;
    net.context    = nullptr;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, TXSZ, rx_buf, RXSZ,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Derive a packet id and a topic count from the first bytes, but these bytes
     * are ALSO the start of the recv stream (we did not consume them). */
    word16 packet_id = (word16)((data[0] << 8) | data[1]);
    if (packet_id == 0) packet_id = 1;

    /* Hold topic filter strings alive for the duration of the calls. */
    std::vector<std::string> topic_storage;
    topic_storage.emplace_back("a/b");
    topic_storage.emplace_back("c/#");

    /* ================= ANCHOR =================
     * This is the exact crashing route from the report:
     *   MqttClient_Unsubscribe -> MqttClient_WaitType ->
     *   MqttClient_HandlePacket -> MqttClient_DecodePacket
     * The unsubscribe ack is read from the recv stream (the fuzz bytes). */
    {
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        MqttTopic topics[2];
        memset(topics, 0, sizeof(topics));
        topics[0].topic_filter = topic_storage[0].c_str();
        topics[0].qos = MQTT_QOS_0;
        topics[1].topic_filter = topic_storage[1].c_str();
        topics[1].qos = MQTT_QOS_1;

        unsub.packet_id   = packet_id;
        unsub.topic_count = 2;
        unsub.topics      = topics;
        unsub.stat        = MQTT_MSG_BEGIN;

        /* This encodes an UNSUBSCRIBE, "writes" it (fz_write), then enters
         * MqttClient_WaitType to read the UNSUBSCRIBE_ACK out of the stream.
         * On the vulnerable build the PoC bytes make DecodePacket write OOB
         * here, reproducing the anchored crash. */
        rc = MqttClient_Unsubscribe(&client, &unsub);
        (void)rc;

#ifdef WOLFMQTT_V5
        if (unsub.ack.props != NULL) {
            MqttClient_PropsFree(unsub.ack.props);
        }
#endif
    }

    /* ================= EXPLORATION =================
     * If the anchored call did not crash (e.g. on a fixed build), keep
     * driving the SAME recv stream through sibling WaitType entry paths,
     * which route DecodePacket with different packet_obj types. These are
     * distinct API-call orders that the fixed code must also survive. */

    /* Re-exercise Subscribe on the same client: reads a SUBSCRIBE_ACK,
     * exercising MqttDecode_SubscribeAck (an uncovered sibling decoder). */
    {
        MqttSubscribe sub;
        memset(&sub, 0, sizeof(sub));

        MqttTopic topics[2];
        memset(topics, 0, sizeof(topics));
        topics[0].topic_filter = topic_storage[0].c_str();
        topics[0].qos = MQTT_QOS_1;
        topics[1].topic_filter = topic_storage[1].c_str();
        topics[1].qos = MQTT_QOS_2;

        sub.packet_id   = (word16)(packet_id + 1);
        sub.topic_count = 2;
        sub.topics      = topics;
        sub.stat        = MQTT_MSG_BEGIN;

        rc = MqttClient_Subscribe(&client, &sub);
        (void)rc;

#ifdef WOLFMQTT_V5
        if (sub.ack.props != NULL) {
            MqttClient_PropsFree(sub.ack.props);
        }
#endif
    }

    /* Finally, drive whatever remains of the stream through the generic
     * message-wait path, which dispatches DecodePacket across all packet
     * types based on the wire bytes themselves. */
    {
        MqttObject msg;
        memset(&msg, 0, sizeof(msg));
        rc = MqttClient_WaitMessage_ex(&client, &msg, 1000);
        (void)rc;
    }

    free(tx_buf);
    free(rx_buf);
    return 0;
}
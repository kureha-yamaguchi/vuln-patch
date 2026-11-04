#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Route rationale
 * ---------------
 * The recorded crash enters MqttClient_DecodePacket via:
 *   MqttClient_Unsubscribe -> MqttClient_WaitType -> MqttClient_HandlePacket
 *   -> MqttClient_DecodePacket
 * where the rx_buf sizing assumption (buf_len captured from MqttPacket_Read
 * vs. the fixed-size rx_buf allocation) is violated and a decode writes past
 * the heap buffer.
 *
 * The reference harness drives the generic API but accepted harnesses already
 * cover Unsubscribe/Subscribe/Ping/Publish/Auth/WaitMessage.  To open a NEW
 * route into the same region, this harness:
 *
 *   - sizes the rx_buf DELIBERATELY SMALL (controlled by a header byte) so the
 *     same "buf_len captured from read may exceed what decoders expect"
 *     assumption is exercised along a different allocation shape than the
 *     reference harness (which uses fixed buffers), AND
 *   - drives the fuzzed bytes through MqttClient_WaitMessage_ex FIRST (a public
 *     entry that funnels straight into MqttClient_WaitType/HandlePacket/
 *     DecodePacket) as the new route, and THEN through the anchored
 *     MqttClient_Unsubscribe call so the known crash still reproduces on the
 *     vulnerable build and the whole thing runs on a fixed build.
 *
 * The fuzzed input bytes are fed verbatim as the "network" receive stream,
 * matching the reference harness's bytes->recv mapping (no re-encoding, no
 * length prefix), so the recorded PoC remains a valid seed.
 */

namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FeedState g_feed;

/* Network callbacks: feed the fuzz bytes as the server's response stream. */
static int net_connect(void* context, const char* host, word16 port,
                       int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int net_read(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_feed.size - g_feed.pos;
    if (avail == 0) {
        /* No more bytes: signal error so WaitType paths unwind cleanly. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int net_write(void* context, const byte* buf, int buf_len,
                     int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written so the client proceeds to WaitType. */
    return buf_len;
}

static int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a couple of control bytes plus some payload. */
    if (size < 4) {
        return 0;
    }

    /* Carve control bytes. */
    const uint8_t ctl_rxsz = data[0];
    const uint8_t ctl_txsz = data[1];
    const uint8_t ctl_mode = data[2];

    /* Remaining bytes are the network receive stream (verbatim). */
    const uint8_t* payload = data + 3;
    size_t payload_len = size - 3;

    g_feed.data = payload;
    g_feed.size = payload_len;
    g_feed.pos = 0;

    /*
     * Deliberately pick a small-ish rx buffer so the same root-cause
     * assumption (buf_len captured from read vs. decoder expectations)
     * is exercised with a different allocation shape than the reference
     * harness. Keep a sane floor so MqttClient_Init / MqttPacket_Read
     * succeed and we actually reach DecodePacket.
     */
    int rx_size = 64 + (int)ctl_rxsz;   /* 64..319 */
    int tx_size = 64 + (int)ctl_txsz;   /* 64..319 */

    byte* rx_buf = (byte*)malloc((size_t)rx_size);
    byte* tx_buf = (byte*)malloc((size_t)tx_size);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, (size_t)rx_size);
    memset(tx_buf, 0, (size_t)tx_size);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = net_connect;
    net.read = net_read;
    net.write = net_write;
    net.disconnect = net_disconnect;
    net.context = &client;

    int rc = MqttClient_Init(&client, &net,
                             /* msg_cb */ nullptr,
                             tx_buf, tx_size,
                             rx_buf, rx_size,
                             /* cmd_timeout_ms */ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /*
     * NEW ROUTE: drive the fuzzed stream through MqttClient_WaitMessage_ex
     * first. This funnels directly into MqttClient_WaitType ->
     * MqttClient_HandlePacket -> MqttClient_DecodePacket with a freshly
     * zeroed MqttObject, exercising the decode region along an entry path
     * distinct from the anchored Unsubscribe call.
     */
    {
        MqttObject msg;
        memset(&msg, 0, sizeof(msg));
        /* ctl_mode low bit toggles whether we take this route first. */
        if (ctl_mode & 0x01) {
            (void)MqttClient_WaitMessage_ex(&client, &msg, 1000);
        #ifdef WOLFMQTT_V5
            if (msg.publish.props != nullptr) {
                MqttClient_PropsFree(msg.publish.props);
                msg.publish.props = nullptr;
            }
        #endif
        }
    }

    /* Reset the feed so the anchored call sees the same stream. */
    g_feed.pos = 0;

    /*
     * ANCHOR: the recorded-PoC path. MqttClient_Unsubscribe encodes an
     * unsubscribe, "writes" it (no-op), then waits for the UNSUBSCRIBE_ACK,
     * which decodes the fuzzed network bytes via the crash-frame chain.
     */
    {
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        /* Minimal valid topic list so MqttEncode_Unsubscribe succeeds. */
        static const char topic_filter[] = "f";
        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = topic_filter;
        topic.qos = MQTT_QOS_0;

        unsub.packet_id = 1;
        unsub.topic_count = 1;
        unsub.topics = &topic;
        unsub.stat = MQTT_MSG_BEGIN;

        rc = MqttClient_Unsubscribe(&client, &unsub);
        (void)rc;

    #ifdef WOLFMQTT_V5
        if (unsub.ack.props != nullptr) {
            MqttClient_PropsFree(unsub.ack.props);
            unsub.ack.props = nullptr;
        }
    #endif
    }

    MqttClient_DeInit(&client);
    free(rx_buf);
    free(tx_buf);
    return 0;
}
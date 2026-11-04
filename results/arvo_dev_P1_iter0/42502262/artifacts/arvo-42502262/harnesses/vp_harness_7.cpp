#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <fuzzer/FuzzedDataProvider.h>

/* This harness opens a route into the under-fuzzed crash region:
 *   MqttClient_Unsubscribe / MqttClient_Subscribe
 *     -> MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket
 *
 * Root cause (from the crash report): the rx_buf handed to the recv callback is
 * sized by the harness, but the decode path trusts the packet's declared
 * remaining-length / internal fields and writes back relative to rx_buf (or the
 * packet_obj), overflowing when the supplied bytes disagree with the declared
 * sizes. We reproduce the fuzzer's bytes->recv mapping (raw bytes streamed into
 * the recv callback, no re-encoding) and drive the same parsed state through
 * sibling entry points. */

namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FeedState g_feed;

/* recv callback: streams the fuzz bytes verbatim into whatever buffer the
 * client asks for. This is the same bytes->API mapping the reference harness
 * uses (its recv() hands fuzzer bytes straight to the client). */
static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remaining = g_feed.size - g_feed.off;
    if (remaining == 0) {
        /* no more data: signal error so the state machine terminates */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;
    memcpy(buf, g_feed.data + g_feed.off, n);
    g_feed.off += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full packet was written so the client proceeds to wait. */
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) return 0;

    FuzzedDataProvider fdp(data, size);

    /* Carve a few control bytes up-front, then the REST of the input is the
     * raw packet stream fed to recv() (the anchor: PoC bytes reach decode
     * unmodified). */
    const uint8_t ctrl0 = fdp.ConsumeIntegral<uint8_t>();
    const uint8_t ctrl1 = fdp.ConsumeIntegral<uint8_t>();

    /* Deliberately choose a SMALL rx_buf sometimes: the root cause is that the
     * decode path trusts declared lengths rather than the actual buffer. A
     * buffer smaller than what the header declares is exactly how the WRITE
     * overflow is provoked. Range tuned to be near the header-min boundary. */
    const size_t rx_size = 2 + (ctrl0 % 255); /* 2 .. 256 */
    const size_t tx_size = 4 + (ctrl1 % 252); /* 4 .. 255 */

    /* Remainder becomes the recv stream. Keep raw: no re-encoding. */
    std::vector<uint8_t> stream = fdp.ConsumeRemainingBytes<uint8_t>();

    g_feed.data = stream.data();
    g_feed.size = stream.size();
    g_feed.off  = 0;

    /* Allocate client buffers on the heap so ASAN can catch OOB writes into
     * them (mirrors the fuzzer-owned allocation in frame #0 of the report). */
    MqttClient* client = (MqttClient*)calloc(1, sizeof(MqttClient));
    MqttNet* net = (MqttNet*)calloc(1, sizeof(MqttNet));
    byte* tx_buf = (byte*)malloc(tx_size);
    byte* rx_buf = (byte*)malloc(rx_size);
    if (!client || !net || !tx_buf || !rx_buf) {
        free(client); free(net); free(tx_buf); free(rx_buf);
        return 0;
    }

    net->connect = fuzz_connect;
    net->read = fuzz_recv;
    net->write = fuzz_write;
    net->disconnect = fuzz_disconnect;
    net->context = client;

    int rc = MqttClient_Init(client, net, /*msg_cb*/ nullptr,
                             tx_buf, (int)tx_size,
                             rx_buf, (int)rx_size,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(client); free(net); free(tx_buf); free(rx_buf);
        return 0;
    }

    /* Mark socket as "connected" so the client doesn't try real networking. */
    client->flags = (MqttClientFlags)(MQTT_CLIENT_FLAG_IS_CONNECTED);

    /* ---- Primary (anchor) path: MqttClient_Unsubscribe ---------------- *
     * This is the exact crash frame (#3). Unsubscribe encodes, "writes"
     * (our stub reports success), then waits for the UNSUBSCRIBE_ACK --
     * driving MqttClient_WaitType -> HandlePacket -> DecodePacket on the
     * recv-supplied stream. */
    {
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        static MqttTopic topics[2];
        memset(topics, 0, sizeof(topics));
        topics[0].topic_filter = "a";
        topics[0].qos = MQTT_QOS_0;
        topics[1].topic_filter = "b";
        topics[1].qos = MQTT_QOS_1;

        unsub.packet_id = (word16)((data[0] << 8) | data[1]);
        unsub.topic_count = 2;
        unsub.topics = topics;
        unsub.stat = MQTT_MSG_BEGIN;

        rc = MqttClient_Unsubscribe(client, &unsub);
        (void)rc;
    }

    /* ---- Sibling path: MqttClient_Subscribe --------------------------- *
     * Different entry into the SAME WaitType/DecodePacket region, decoding a
     * SUBSCRIBE_ACK instead. Reset the feed so the same fuzz bytes are tried
     * through a different decode branch (MqttDecode_SubscribeAck vs
     * MqttDecode_UnsubscribeAck). */
    {
        g_feed.off = 0;

        MqttSubscribe sub;
        memset(&sub, 0, sizeof(sub));

        static MqttTopic stopics[1];
        memset(stopics, 0, sizeof(stopics));
        stopics[0].topic_filter = "x";
        stopics[0].qos = MQTT_QOS_2;

        sub.packet_id = (word16)((ctrl0 << 8) | ctrl1);
        sub.topic_count = 1;
        sub.topics = stopics;
        sub.stat = MQTT_MSG_BEGIN;

        rc = MqttClient_Subscribe(client, &sub);
        (void)rc;
    }

    /* ---- Sibling path: MqttClient_Ping_ex ----------------------------- *
     * Minimal WaitType entry, decoding a PINGRESP. Cheap extra coverage of
     * the DecodePacket dispatch over the same bytes. */
    {
        g_feed.off = 0;

        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        ping.stat = MQTT_MSG_BEGIN;

        rc = MqttClient_Ping_ex(client, &ping);
        (void)rc;
    }

    free(client);
    free(net);
    free(tx_buf);
    free(rx_buf);
    return 0;
}
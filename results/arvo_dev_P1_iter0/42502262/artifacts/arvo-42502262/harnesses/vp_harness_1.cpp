#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fuzzer/FuzzedDataProvider.h>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Harness that reconstructs the reference harness's bytes->recv feeding ----
 * The reference fuzzer installs a MqttNet whose recv callback returns bytes
 * drawn from the fuzz input.  MqttPacket_Read assembles a packet into rx_buf
 * using the fixed-header remaining-length, then MqttClient_DecodePacket decodes
 * that into the ack object.  The crash is a heap-buffer-overflow WRITE in the
 * decode step because rx_buf is sized small while the decode walks further.
 *
 * We drive the same parsed state into MqttClient_DecodePacket through several
 * public wait-type entry points (Unsubscribe is the original; Subscribe, Ping,
 * Publish, WaitMessage are siblings that reach the same decode call graph).
 */

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

/* recv: feed remaining fuzz bytes to the client. Mimics the reference
 * harness's recv() which returns fuzzer-controlled bytes. */
int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzCtx* c = static_cast<FuzzCtx*>(context);
    if (c == nullptr || buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t avail = (c->pos <= c->size) ? (c->size - c->pos) : 0;
    if (avail == 0)
        return MQTT_CODE_ERROR_NETWORK; /* no more data -> error, unblocks read */

    int n = buf_len;
    if ((size_t)n > avail)
        n = (int)avail;

    memcpy(buf, c->data + c->pos, (size_t)n);
    c->pos += (size_t)n;
    return n;
}

int mqtt_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* Pretend the full packet was written so the caller proceeds to the
     * wait/decode phase, which is where the overflow lives. */
    return buf_len;
}

int mqtt_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4)
        return 0;

    FuzzedDataProvider fdp(data, size);

    /* ---- carve small control bytes, then hand the REMAINDER to recv ----
     * The reference PoC's bytes are the network stream; we keep that mapping:
     * the remaining raw bytes become the bytes recv() returns. We only steal
     * a couple of leading control bytes to pick which entry point and buffer
     * sizes to use, exercising the root cause (small rx_buf vs decoded len). */
    const uint8_t mode      = fdp.ConsumeIntegral<uint8_t>();
    const uint8_t szsel     = fdp.ConsumeIntegral<uint8_t>();

    /* Buffer sizes deliberately small-ish to keep the same overflow condition
     * the fuzzer-allocated rx_buf created (decode writes past buffer end). */
    static const int kSizes[] = { 8, 16, 32, 64, 128, 256, 512, 1024 };
    const int rx_sz = kSizes[szsel % (sizeof(kSizes)/sizeof(kSizes[0]))];
    const int tx_sz = 1024;

    /* Remaining bytes feed the network recv path (unchanged, no re-encoding). */
    std::vector<uint8_t> stream = fdp.ConsumeRemainingBytes<uint8_t>();

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    FuzzCtx ctx;
    ctx.data = stream.empty() ? (const uint8_t*)"" : stream.data();
    ctx.size = stream.size();
    ctx.pos  = 0;

    net.connect    = mqtt_connect;
    net.read       = mqtt_recv;
    net.write      = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context    = &ctx;

    std::vector<byte> tx_buf(tx_sz, 0);
    std::vector<byte> rx_buf(rx_sz, 0);

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), (int)tx_buf.size(),
                             rx_buf.data(), (int)rx_buf.size(),
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return 0;

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Keep a persistent topic string for sub/unsub/publish. */
    static const char topic_str[] = "t/#";

    /* ---- Drive the decode path through the various wait-type entry points.
     * Each of these ultimately calls MqttClient_WaitType -> MqttPacket_Read
     * (which pulls our fuzz stream) -> MqttClient_DecodePacket, the crash site.
     * The original PoC went in via Unsubscribe; the others are siblings. */
    switch (mode % 6) {
        case 0: {
            /* ORIGINAL anchor: Unsubscribe */
            MqttUnsubscribe unsub;
            MqttTopic topics[1];
            memset(&unsub, 0, sizeof(unsub));
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = topic_str;
            topics[0].qos = MQTT_QOS_0;
            unsub.packet_id   = 1;
            unsub.topic_count = 1;
            unsub.topics      = topics;
            unsub.stat        = MQTT_MSG_BEGIN;
            (void)MqttClient_Unsubscribe(&client, &unsub);
            break;
        }
        case 1: {
            /* Sibling: Subscribe (same WaitType -> DecodePacket path) */
            MqttSubscribe sub;
            MqttTopic topics[1];
            memset(&sub, 0, sizeof(sub));
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = topic_str;
            topics[0].qos = MQTT_QOS_1;
            sub.packet_id   = 2;
            sub.topic_count = 1;
            sub.topics      = topics;
            sub.stat        = MQTT_MSG_BEGIN;
            (void)MqttClient_Subscribe(&client, &sub);
            break;
        }
        case 2: {
            /* Sibling: Ping */
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            ping.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Ping_ex(&client, &ping);
            break;
        }
        case 3: {
            /* Sibling: Publish (decode of pub-ack / payload read path) */
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            pub.packet_id   = 3;
            pub.topic_name  = topic_str;
            pub.qos         = MQTT_QOS_1;
            pub.buffer      = NULL;
            pub.total_len   = 0;
            pub.stat        = MQTT_MSG_BEGIN;
            (void)MqttClient_Publish(&client, &pub);
            break;
        }
        case 4: {
            /* Sibling: WaitMessage drives WaitType with a generic MqttObject */
            MqttObject msg;
            memset(&msg, 0, sizeof(msg));
            (void)MqttClient_WaitMessage_ex(&client, &msg, 1000);
            break;
        }
        case 5: {
#ifdef WOLFMQTT_V5
            /* Sibling: Auth (v5 only) */
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            auth.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Auth(&client, &auth);
#else
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            ping.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Ping_ex(&client, &ping);
#endif
            break;
        }
        default:
            break;
    }

    /* Teardown. */
    (void)MqttClient_DeInit(&client);

    return 0;
}
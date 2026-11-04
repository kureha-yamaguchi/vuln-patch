#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------------------------------------------------------------------ *
 * Route: MqttClient_Subscribe -> MqttClient_WaitType ->
 *        MqttPacket_Read (our fake recv feeds the fuzzed bytes) ->
 *        MqttClient_DecodePacket -> packet decoders -> MqttDecode_Props
 *        -> MqttDecode_Vbi.
 *
 * This differs from the reference/anchor route (MqttClient_WaitMessage):
 * we go in through a request-oriented public API (MqttClient_Subscribe)
 * which waits for the ack while our network feed returns arbitrary
 * fuzzed bytes, so the decoder is driven on whatever packet type the
 * fuzzer selects (DISCONNECT, SUBACK, PUBLISH, CONNACK, AUTH, ...).
 * The fuzzed bytes are passed through verbatim (no re-encoding), which
 * keeps the recorded PoC valid as a seed for the MqttDecode_Props path.
 * ------------------------------------------------------------------ */

namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FeedState g_feed;

/* Network recv callback: hand out the fuzzed bytes, then signal EOF. */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t remain = (g_feed.pos < g_feed.size) ? (g_feed.size - g_feed.pos) : 0;
    if (remain == 0) {
        /* no more bytes: fail so the client stops waiting */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* Pretend everything was written; we don't care about outbound bytes. */
    return buf_len;
}

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Persistent library objects, initialised once. */
struct Harness {
    MqttClient client;
    MqttNet    net;
    std::vector<byte> tx_buf;
    std::vector<byte> rx_buf;
    bool inited = false;
};

static Harness* g_h = nullptr;

static Harness* get_harness()
{
    if (g_h) return g_h;

    Harness* h = new Harness();
    memset(&h->client, 0, sizeof(h->client));
    memset(&h->net, 0, sizeof(h->net));

    h->tx_buf.assign(1024, 0);
    h->rx_buf.assign(1024, 0);

    h->net.connect    = fuzz_connect;
    h->net.read       = fuzz_recv;
    h->net.write      = fuzz_write;
    h->net.disconnect = fuzz_disconnect;
    h->net.context    = nullptr;

    int rc = MqttClient_Init(&h->client, &h->net, nullptr,
                             h->tx_buf.data(), (int)h->tx_buf.size(),
                             h->rx_buf.data(), (int)h->rx_buf.size(),
                             1000 /*cmd timeout*/);
    if (rc != MQTT_CODE_SUCCESS) {
        delete h;
        return nullptr;
    }

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property decode paths are taken. */
    h->client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    h->inited = true;
    g_h = h;
    return g_h;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    Harness* h = get_harness();
    if (!h)
        return 0;

#ifdef WOLFMQTT_V5
    h->client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Reset per-input feed state: the client's recv callback will stream
     * the fuzzed bytes verbatim. This keeps the PoC's byte->packet mapping
     * identical to the reference harness (raw bytes into MqttPacket_Read). */
    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos  = 0;

    /* Reset message state so WaitType starts fresh each input. */
    memset(&h->client.msg, 0, sizeof(h->client.msg));
    h->client.packet.stat = MQTT_PK_BEGIN;
    h->client.read.pos = 0;
    h->client.read.total = 0;

    /* Build a SUBSCRIBE request that will issue the wait; the subscribe
     * encode produces outbound bytes we discard, then the client waits
     * for a SUBSCRIBE_ACK, at which point our recv feeds the fuzzed bytes
     * into MqttPacket_Read -> MqttClient_DecodePacket -> decoders. */
    MqttSubscribe subscribe;
    memset(&subscribe, 0, sizeof(subscribe));

    MqttTopic topic;
    memset(&topic, 0, sizeof(topic));
    static const char kTopic[] = "f/#";
    topic.topic_filter = kTopic;
    topic.qos = MQTT_QOS_0;

    subscribe.packet_id = 1;
    subscribe.topic_count = 1;
    subscribe.topics = &topic;

    /* This call drives WaitType and feeds our bytes into the decoders.
     * On the vulnerable build the known overflow in MqttDecode_Vbi (via
     * MqttDecode_Props) can fire here for any packet type whose property
     * block passes the outer check but whose string/binary length prefix
     * runs past the buffer. On the fixed build it should return a clean
     * error and this harness continues to explore. */
    (void)MqttClient_Subscribe(&h->client, &subscribe);

    /* Second route in the same input: feed the bytes again directly through
     * a stateless packet decoder so the fuzzer also exercises the DISCONNECT
     * property path (the PoC's own site) without the subscribe wrapper.
     * We copy into a tightly-sized heap buffer so ASan has exact bounds. */
    {
        byte* tight = (byte*)malloc(size);
        if (tight) {
            memcpy(tight, data, size);

            MqttDisconnect disc;
            memset(&disc, 0, sizeof(disc));
            int rc = MqttDecode_Disconnect(tight, (int)size, &disc);
#ifdef WOLFMQTT_V5
            if (rc >= 0 && disc.props) {
                MqttProps_Free(disc.props);
            }
#else
            (void)rc;
#endif
            free(tight);
        }
    }

    return 0;
}
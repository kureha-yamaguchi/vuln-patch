#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- mock transport state ---- */
namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzCtx g_ctx;

/* recv feeds sequential fuzz bytes into the rx buffer, exactly like the
 * reference harness's recv (copies as many bytes as requested from the
 * remaining fuzz stream; signals disconnect when exhausted). */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) return 0;
    if (g_ctx.pos >= g_ctx.size) {
        /* no more data -> emulate connection error so the state machine
         * stops cleanly instead of spinning */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = g_ctx.size - g_ctx.pos;
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_ctx.data + g_ctx.pos, n);
    g_ctx.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* pretend the whole packet was written */
    return buf_len;
}

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4) return 0;

    /* ----- carve controlling fields from the front of the input -----
     * The reference harness consumes some leading bytes to build the
     * subscribe topic list (count + per-topic data) and then the
     * remainder of the stream becomes the socket recv payload. We mirror
     * that split here: a small prefix drives the number of topics (the
     * count that MqttDecode_SubscribeAck will write one return-code byte
     * for, per topic), and the rest is handed to the mock recv. */

    /* Number of topics: controlled by fuzzer, not clamped to "safe". */
    const uint16_t raw_topics = (uint16_t)((data[0] << 8) | data[1]);
    const size_t MAX_TOPICS = 50; /* same bound the reference harness uses */
    size_t num_topics = raw_topics % (MAX_TOPICS + 1);

    size_t cursor = 2;

    /* Build topic strings from the input, consuming length-prefixed chunks,
     * exactly in the spirit of the reference Topic::Generate. */
    std::vector<std::string> topic_strings;
    topic_strings.reserve(num_topics ? num_topics : 1);
    std::vector<MqttTopic> topics;

    for (size_t i = 0; i < num_topics; i++) {
        if (cursor >= size) break;
        uint8_t slen = data[cursor++];
        std::string s;
        for (uint8_t j = 0; j < slen && cursor < size; j++) {
            s.push_back((char)data[cursor++]);
        }
        topic_strings.push_back(std::move(s));
    }

    /* ensure at least one topic so Subscribe actually encodes something */
    if (topic_strings.empty()) {
        topic_strings.push_back(std::string("t"));
    }

    for (size_t i = 0; i < topic_strings.size(); i++) {
        MqttTopic t;
        memset(&t, 0, sizeof(t));
        t.topic_filter = topic_strings[i].c_str();
        t.qos = MQTT_QOS_0;
        topics.push_back(t);
    }

    /* Everything from 'cursor' onward is the socket recv payload (the
     * fuzzer-controlled SUBSCRIBE_ACK packet). This is the anchor: the
     * recorded PoC's tail bytes flow here unchanged. */
    if (cursor > size) cursor = size;
    g_ctx.data = data + cursor;
    g_ctx.size = size - cursor;
    g_ctx.pos  = 0;

    /* ----- stand up a connected-looking client ----- */
    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &g_ctx;

    /* rx buffer deliberately modest so that a declared remaining-length /
     * ack-code count larger than this buffer overflows it, matching the
     * root-cause condition (rx_buf smaller than parsed length). */
    const int RX_BUF_LEN = 256;
    const int TX_BUF_LEN = 1024;
    byte* tx_buf = (byte*)malloc(TX_BUF_LEN);
    byte* rx_buf = (byte*)malloc(RX_BUF_LEN);
    if (!tx_buf || !rx_buf) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, TX_BUF_LEN,
                             rx_buf, RX_BUF_LEN,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ----- NEW ROUTE: MqttClient_Subscribe (H1) -----
     * This drives MqttClient_WaitType -> MqttClient_DecodePacket with the
     * SUBSCRIBE_ACK branch -> MqttDecode_SubscribeAck, which writes one
     * return-code byte per subscribed topic into packet_obj based on a
     * count derived from the packet header. The fuzzer owns the recv bytes
     * that form that header, so a declared length exceeding RX_BUF_LEN
     * exercises the same unchecked-length class as the PoC, via a different
     * public entry point (Subscribe instead of Unsubscribe). */
    MqttSubscribe subscribe;
    memset(&subscribe, 0, sizeof(subscribe));
    subscribe.packet_id    = (word16)((data[2] << 8) | data[3]);
    subscribe.topic_count  = (word16)topics.size();
    subscribe.topics       = topics.data();

    rc = MqttClient_Subscribe(&client, &subscribe);
    (void)rc;

#ifdef WOLFMQTT_V5
    if (subscribe.ack.props != NULL) {
        MqttClient_PropsFree(subscribe.ack.props);
    }
#endif

    /* best-effort cleanup of client-owned response lists is internal; we do
     * not free rx/tx while the client might still reference them during an
     * in-flight op, but this call has returned, so release them now. */
    free(tx_buf);
    free(rx_buf);

    return 0;
}
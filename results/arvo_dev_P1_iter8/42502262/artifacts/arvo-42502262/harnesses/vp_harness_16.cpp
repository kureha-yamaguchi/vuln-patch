#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------------------------------------------------------------------ *
 * H7: Drive MqttClient_Auth() so WaitType waits for AUTH and
 * DecodePacket dispatches the AUTH branch (MqttDecode_Auth) on fuzzed
 * recv data. This opens a brand new route (MqttClient_Auth) into the
 * crash region that no accepted harness exercises.
 * ------------------------------------------------------------------ */

namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FeedState g_feed;

/* Network callbacks -------------------------------------------------- */

static int my_connect(void* context, const char* host, word16 port,
                      int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int my_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remaining = g_feed.size - g_feed.pos;
    if (remaining == 0) {
        /* No more data -> emulate a closed/errored socket so the
         * read loop terminates instead of spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int my_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written so the library proceeds to WaitType. */
    return buf_len;
}

static int my_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* One-time library init flag. */
static bool g_wolf_init_done = false;

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    if (!g_wolf_init_done) {
        /* wolfMQTT has no heavy global init; MqttClient_Init handles it. */
        g_wolf_init_done = true;
    }

    /* Carve a tiny prefix to control reason-code / property fields that
     * MqttDecode_Auth reads. We let the fuzzer own these bytes fully. */
    const uint8_t ctl_reason = data[0];
    const uint8_t ctl_proplen = data[1];
    const uint8_t ctl_protlvl = data[2];

    /* Build the recv stream presented to the library. We splice a small
     * synthetic AUTH-flavoured header in front of the raw fuzz bytes so
     * the fuzzer starts "inside the right dialect": first byte carries
     * the AUTH packet type nibble; the rest is the remaining-length VBI
     * and payload, all owned by the fuzzer. */
    std::vector<uint8_t> stream;
    stream.reserve(size + 8);

    /* AUTH packet type nibble in the high bits of the first header byte. */
    stream.push_back((uint8_t)(MQTT_PACKET_TYPE_AUTH << 4));

    /* Remaining length VBI: let the fuzzer drive it via ctl bytes; keep
     * it single-byte-ish but do NOT clamp to a "safe" value. */
    stream.push_back((uint8_t)(size & 0x7F)); /* low 7 bits */

    /* reason code + property length are what MqttDecode_Auth parses. */
    stream.push_back(ctl_reason);
    stream.push_back(ctl_proplen);

    /* Append the raw fuzz payload verbatim (anchor: same bytes, no
     * re-encoding) so mutations of the PoC flow straight into the
     * decode path. */
    stream.insert(stream.end(), data, data + size);

    g_feed.data = stream.data();
    g_feed.size = stream.size();
    g_feed.pos  = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = my_connect;
    net.read       = my_recv;
    net.write      = my_write;
    net.disconnect = my_disconnect;
    net.context    = nullptr;

    /* Allocate tx/rx buffers owned by us; keep them small & fast. */
    const int tx_len = 1024;
    const int rx_len = 1024;
    byte* tx_buf = (byte*)malloc(tx_len);
    byte* rx_buf = (byte*)malloc(rx_len);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc;
    try {
        rc = MqttClient_Init(&client, &net, nullptr,
                             tx_buf, tx_len, rx_buf, rx_len,
                             1000 /* cmd_timeout_ms */);
    } catch (...) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = (byte)ctl_protlvl;
#else
    (void)ctl_protlvl;
#endif

    /* Build the auth object. MqttClient_Auth -> WaitType -> DecodePacket
     * will wait for AUTH and dispatch MqttDecode_Auth on the fuzzed
     * recv stream. */
    MqttAuth auth;
    memset(&auth, 0, sizeof(auth));
    auth.reason_code = (byte)ctl_reason;

    try {
        rc = MqttClient_Auth(&client, &auth);
        (void)rc;
    } catch (...) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Release any properties the decode allocated (library owns them
     * until we free via the public API). */
    try {
        if (auth.props != nullptr) {
            MqttClient_PropsFree(auth.props);
        }
    } catch (...) {
        /* fall through to buffer free */
    }
#endif

    free(tx_buf);
    free(rx_buf);
    return 0;
}
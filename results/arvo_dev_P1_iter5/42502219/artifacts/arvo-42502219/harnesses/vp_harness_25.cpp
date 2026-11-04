#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------------------------------------------------------------------ *
 * H7: drive MqttClient_WaitMessage -> WaitType -> MqttPacket_Read ->
 *     MqttDecode_Vbi via a fixed-header remaining-length VBI whose
 *     continuation bits imply more bytes than are actually present.
 *
 * We feed the fuzz bytes to the library's recv callback, which hands
 * them to MqttPacket_Read exactly as the reference harness does
 * (no re-encoding, no length prefix). The fuzzer owns the VBI bytes
 * in the fixed header, so it can make the continuation math wrap.
 * ------------------------------------------------------------------ */

namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FeedState g_feed;

/* recv: hand out the fuzz payload a chunk at a time. When exhausted,
 * return 0 so the client stops waiting (do not block / loop forever). */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;

    if (buf_len <= 0)
        return 0;

    size_t remain = (g_feed.pos < g_feed.size) ? (g_feed.size - g_feed.pos) : 0;
    if (remain == 0) {
        /* No more data: signal a read error so the wait loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;

    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len;
}

static int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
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

/* Persistent, library-owned state, initialised once. */
struct Harness {
    MqttClient client;
    MqttNet    net;
    std::vector<byte> tx_buf;
    std::vector<byte> rx_buf;
    bool ok = false;

    Harness() {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        tx_buf.resize(1024);
        rx_buf.resize(1024);

        net.connect = fuzz_connect;
        net.read    = fuzz_recv;
        net.write   = fuzz_write;
        net.disconnect = fuzz_disconnect;
        net.context = nullptr;

        int rc = MqttClient_Init(&client, &net, nullptr,
                                 tx_buf.data(), (int)tx_buf.size(),
                                 rx_buf.data(), (int)rx_buf.size(),
                                 1000 /*cmd_timeout_ms*/);
        if (rc == MQTT_CODE_SUCCESS) {
            ok = true;
        }
    }
};

static Harness* g_h = nullptr;

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    if (g_h == nullptr) {
        g_h = new Harness();
    }
    if (!g_h || !g_h->ok)
        return 0;

    MqttClient* client = &g_h->client;

    /* Reset the per-message parse state so each input starts clean.
     * These are the fields MqttClient_WaitType / MqttPacket_Read use to
     * track progress across the state machine. */
    memset(&client->msg, 0, sizeof(client->msg));
    memset(&client->packet, 0, sizeof(client->packet));
    memset(&client->read, 0, sizeof(client->read));
#ifdef WOLFMQTT_V5
    /* Make sure the v5 property-decoding branch is taken. */
    client->protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Point the recv callback at the fuzz bytes. We splice the first
     * byte (packet type / flags) through verbatim and let the fuzzer own
     * the following remaining-length VBI bytes so it can set the high
     * continuation bits (0x80...) that make the header VBI run past the
     * supplied data. No re-encoding: (data,size) is delivered byte-for-byte
     * to MqttPacket_Read via recv, exactly the PoC's mapping. */
    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos  = 0;

    /* Route-in: the public entry point MqttClient_WaitMessage, which the
     * accepted set reaches only generically. Here it drives a header
     * crafted so MqttPacket_Read's own MqttDecode_Vbi call (H7) is the
     * first guard the wrapped/short buffer length must survive. */
    (void)MqttClient_WaitMessage(client, 1000 /*timeout_ms*/);

    /* Free any properties the decode may have attached to the message
     * object so we do not leak across iterations. The library owns the
     * rx/tx buffers; we never free those. */
#ifdef WOLFMQTT_V5
    if (client->msg.disconnect.props != nullptr) {
        MqttProps_Free(client->msg.disconnect.props);
        client->msg.disconnect.props = nullptr;
    }
    if (client->msg.connect_ack.props != nullptr) {
        MqttProps_Free(client->msg.connect_ack.props);
        client->msg.connect_ack.props = nullptr;
    }
    if (client->msg.publish.props != nullptr) {
        MqttProps_Free(client->msg.publish.props);
        client->msg.publish.props = nullptr;
    }
#endif

    return 0;
}
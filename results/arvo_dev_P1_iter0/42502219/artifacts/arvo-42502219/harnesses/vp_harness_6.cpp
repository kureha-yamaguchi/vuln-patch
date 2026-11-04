#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* The fuzzed packet bytes are delivered to the library through the recv
 * callback, mimicking the reference harness's byte-to-API mapping:
 * (data,size) are the raw on-wire bytes that MqttPacket_Read consumes. */

namespace {

struct FuzzFeed {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FuzzFeed g_feed;

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t avail = g_feed.size - g_feed.pos;
    if (avail == 0) {
        /* nothing left: signal a read error so the client stops looping */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

void msg_cb_dummy(void) {}

static int message_cb(MqttClient *client, MqttMessage *message,
    byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return 0;

    /* Feed the fuzzed bytes through the recv callback */
    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos  = 0;

    const int kBufSize = 1024;
    std::vector<byte> tx_buf(kBufSize, 0);
    std::vector<byte> rx_buf(kBufSize, 0);

    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &client;

    int rc = MqttClient_Init(&client, &net, message_cb,
        tx_buf.data(), kBufSize, rx_buf.data(), kBufSize,
        1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure v5 property decoding path (MqttDecode_Props) is enabled so the
     * DISCONNECT / PUBLISH / ACK packets drive MqttDecode_Vbi through the
     * property-length and property-type VBI reads. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the full receive/decode path: MqttClient_WaitMessage ->
     * WaitMessage_ex -> WaitType -> MqttPacket_Read (via our recv) ->
     * MqttClient_DecodePacket -> MqttDecode_Disconnect / etc ->
     * MqttDecode_Props -> MqttDecode_Vbi.
     *
     * The first byte of the fuzzed data selects the MQTT packet type
     * (as consumed by MqttPacket_Read), exactly as the recorded PoC's
     * leading 0x40 does. We call WaitMessage repeatedly to exercise
     * re-entrant decoding of consecutive packets from the same buffer. */
    for (int i = 0; i < 4; i++) {
        rc = MqttClient_WaitMessage(&client, 1000);
        if (rc < 0)
            break;
        if (g_feed.pos >= g_feed.size)
            break;
    }

    return 0;
}
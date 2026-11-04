#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Per-call feed of fuzz bytes into MqttPacket_Read via the net recv callback. */
namespace {
struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};
FeedState g_feed;

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remain = g_feed.size - g_feed.pos;
    if (remain == 0) {
        /* No more data: signal error so the read loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend all bytes were written. */
    return buf_len;
}

int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}
} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos = 0;

    /* Buffers large enough to hold the PoC and then some. */
    const int kBufLen = 2048;
    byte* tx_buf = (byte*)malloc(kBufLen);
    byte* rx_buf = (byte*)malloc(kBufLen);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &client;

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf, kBufLen, rx_buf, kBufLen,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the full decode path: MqttClient_WaitMessage ->
     * MqttClient_WaitType -> MqttPacket_Read (pulls our fuzz bytes) ->
     * MqttClient_DecodePacket -> MqttDecode_* (including Disconnect/Props/Vbi).
     * This is the anchor path for the recorded PoC. */
    MqttClient_WaitMessage(&client, 1000);

    /* Explore: re-enter with a fresh feed offset so the same bytes are
     * re-parsed, exercising re-entrant use of the decode state machine. */
    g_feed.pos = 0;
    MqttClient_WaitMessage_ex(&client, &client.msg, 1000);

    MqttClient_DeInit(&client);

    free(tx_buf);
    free(rx_buf);
    return 0;
}
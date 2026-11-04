#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cstdlib>

/* Per-invocation feed state for the recv callback */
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
    if (buf_len <= 0) return 0;
    size_t remain = g_feed.size - g_feed.pos;
    if (remain == 0) {
        /* No more data; signal error to stop the read loop */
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
    return buf_len;
}

int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}
} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    /* Feed state used by recv callback - mirror the raw bytes as the reference
     * harness does: the PoC bytes become the on-wire packet bytes. */
    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos  = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &client;

    /* Allocate rx/tx buffers sized to the input (allocation that the crash
     * report attributes the overflowed memory to). */
    int buf_len = (int)size;
    if (buf_len < 16) buf_len = 16;

    byte* tx_buf = (byte*)malloc(buf_len);
    byte* rx_buf = (byte*)malloc(buf_len);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, buf_len,
                             rx_buf, buf_len,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Primary route: drive the raw bytes through the generic message wait
     * path -> MqttPacket_Read -> MqttClient_DecodePacket ->
     * MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi. */
    (void)MqttClient_WaitMessage(&client, 1000);

    /* Exploration: re-run against the same bytes via the explicit
     * WaitMessage_ex entry (sibling public entry into WaitType), resetting
     * the feed and message state so the parse starts over. This opens the
     * same decode call graph through a different public surface. */
    g_feed.pos = 0;
    memset(&client.msg, 0, sizeof(client.msg));
    client.packet.stat = MQTT_PK_BEGIN;
    (void)MqttClient_WaitMessage_ex(&client, &client.msg, 1000);

    MqttClient_DeInit(&client);

    free(tx_buf);
    free(rx_buf);
    return 0;
}
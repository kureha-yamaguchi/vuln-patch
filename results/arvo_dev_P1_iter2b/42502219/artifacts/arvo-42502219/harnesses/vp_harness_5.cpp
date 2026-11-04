#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

/* Per-invocation feed state for the recv callback */
namespace {
struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t off;
};
static FeedState g_feed;
}

/* Net callbacks -- mirror the reference harness forms */
static int mqtt_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == NULL || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t avail = (g_feed.off < g_feed.size) ? (g_feed.size - g_feed.off) : 0;
    if (avail == 0) {
        /* No more data: signal error so the read loop terminates */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.off, n);
    g_feed.off += n;
    return (int)n;
}

static int mqtt_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int mqtt_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0)
        return 0;

    /* Set up feed state consumed by the recv callback.
     * The PoC bytes are handed to MqttPacket_Read exactly as-is,
     * matching the reference harness's recv-driven mapping. */
    g_feed.data = data;
    g_feed.size = size;
    g_feed.off  = 0;

    MqttClient  client;
    MqttNet     net;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = mqtt_connect;
    net.read       = mqtt_recv;
    net.write      = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context    = &client;

    /* Provide rx/tx buffers at least as large as the input so the whole
     * PoC can land in rx_buf -- this is the allocation the crash report
     * attributes to Initialize(). */
    int buf_len = (int)size + 16;
    if (buf_len < 1024) buf_len = 1024;

    byte* tx_buf = (byte*)malloc((size_t)buf_len);
    byte* rx_buf = (byte*)malloc((size_t)buf_len);
    if (tx_buf == NULL || rx_buf == NULL) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, (size_t)buf_len);
    memset(rx_buf, 0, (size_t)buf_len);

    if (MqttClient_Init(&client, &net, NULL, tx_buf, buf_len,
                        rx_buf, buf_len, 1000) != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure v5 decode path (properties) is active -- the crash is in
     * MqttDecode_Props reached from MqttDecode_Disconnect under V5. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* DIRECT ROUTE: WaitMessage pumps a packet in via the recv callback,
     * decodes it, and -- for a DISCONNECT packet with properties -- walks
     * into MqttDecode_Props -> MqttDecode_Vbi, the faulting region.
     * client->msg starts zeroed (MQTT_MSG_BEGIN == 0). */
    int rc = MqttClient_WaitMessage(&client, 1000);
    (void)rc;

    /* EXPLORE: re-drive from a fresh state so mutated inputs can take
     * repeated / re-entrant paths through the same decode region.
     * Reset the feed and the message state, then wait again. */
    g_feed.off = 0;
    memset(&client.msg, 0, sizeof(client.msg));
    memset(rx_buf, 0, (size_t)buf_len);
    rc = MqttClient_WaitMessage_ex(&client, &client.msg, 1000);
    (void)rc;

    MqttClient_DeInit(&client);

    free(tx_buf);
    free(rx_buf);

    return 0;
}
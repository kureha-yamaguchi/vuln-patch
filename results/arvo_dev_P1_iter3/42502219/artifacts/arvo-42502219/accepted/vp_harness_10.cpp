#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Buffer-feeding state for the recv callback: we hand the fuzzed bytes
   straight into client->rx_buf, exactly as the reference harness does. */
namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FeedState g_feed;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remain = (g_feed.off < g_feed.size) ? (g_feed.size - g_feed.off) : 0;
    if (remain == 0) {
        /* No more data: signal error so MqttPacket_Read gives up rather than
           spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;
    memcpy(buf, g_feed.data + g_feed.off, n);
    g_feed.off += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend all bytes were written so encode/send paths succeed. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least the fixed-header minimum to be meaningful. */
    if (size < 2)
        return 0;

    /* Carve a mutable copy of the whole payload; this is the exact byte range
       the reference harness hands to the API (no length prefix, no re-encode).
       We force the first byte to the CONNECT_ACK packet type (0x20) so the
       same bytes route into MqttDecode_ConnectAck -> MqttDecode_Props ->
       MqttDecode_Vbi (sibling H3), while leaving every other controlling
       field (remain_len VBI, props_len VBI, property identifier/value bytes)
       fully under the fuzzer's control. */
    uint8_t* buf = (uint8_t*)malloc(size);
    if (buf == nullptr)
        return 0;
    memcpy(buf, data, size);
    buf[0] = (uint8_t)(MQTT_PACKET_TYPE_CONNECT_ACK << 4);

    g_feed.data = buf;
    g_feed.size = size;
    g_feed.off  = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = mqtt_connect_cb;
    net.read       = mqtt_recv_cb;
    net.write      = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context    = &client;

    /* Separate tx/rx buffers so the rx buffer (the one overrun in the crash)
       has a precise, ASAN-tracked extent. The reference harness allocates its
       rx buffer in Initialize(); we mirror that with a malloc'd buffer sized to
       the payload so the heap-buffer-overflow at the tail is detectable. */
    const int rx_len = (int)size;
    const int tx_len = (int)size + 16;
    byte* rx_buf = (byte*)malloc(rx_len > 0 ? rx_len : 1);
    byte* tx_buf = (byte*)malloc(tx_len);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(buf);
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, tx_len,
                             rx_buf, rx_len,
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        MqttClient_DeInit(&client);
        free(buf);
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property-decode path is taken. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* NEW ROUTE: drive the same bytes through MqttClient_Connect, a public
       entry point not exercised by the accepted harnesses. Internally it
       encodes a CONNECT, then waits for a CONNECT_ACK via MqttClient_WaitType,
       which decodes our crafted rx buffer through MqttDecode_ConnectAck ->
       MqttDecode_Props -> MqttDecode_Vbi (the assigned sibling site H3). */
    {
        MqttConnect mc;
        memset(&mc, 0, sizeof(mc));
        mc.keep_alive_sec = 60;
        mc.clean_session  = 1;
        mc.client_id      = "f";
#ifdef WOLFMQTT_V5
        mc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        /* The write callback swallows the encoded CONNECT; the read callback
           then feeds our fuzzed CONNECT_ACK bytes. */
        (void)MqttClient_Connect(&client, &mc);
    }

    /* Also exercise the generic wait path on the same (reset) buffer, mirroring
       the reference harness's wait() so the anchored decode runs even if the
       Connect path above returned early on an encode/state check. */
    g_feed.off = 0;
    (void)MqttClient_WaitMessage(&client, 1000);

    MqttClient_DeInit(&client);
    free(buf);
    free(rx_buf);
    free(tx_buf);
    return 0;
}
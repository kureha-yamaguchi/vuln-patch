#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FeedState g_feed;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = g_feed.size - g_feed.pos;
    if (avail == 0) {
        /* No more data: signal error to stop the read loop */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb(MqttClient* client, MqttMessage* message, byte msg_new,
                  byte msg_complete) {
    (void)client; (void)message; (void)msg_new; (void)msg_complete;
    return MQTT_CODE_SUCCESS;
}

static bool g_init = false;
static MqttClient g_client;
static MqttNet g_net;
static byte g_tx_buf[4096];
static byte g_rx_buf[4096];

static bool InitOnce() {
    if (g_init) return true;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect = mqtt_connect_cb;
    g_net.read = mqtt_recv_cb;
    g_net.write = mqtt_write_cb;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context = &g_client;

    int rc = MqttClient_Init(&g_client, &g_net, msg_cb,
                             g_tx_buf, (int)sizeof(g_tx_buf),
                             g_rx_buf, (int)sizeof(g_rx_buf),
                             1000);
    if (rc != MQTT_CODE_SUCCESS) return false;

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_init = true;
    return true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;
    if (size > sizeof(g_rx_buf)) return 0;

    try {
        if (!InitOnce()) return 0;
    } catch (...) {
        return 0;
    }

    /* Reset per-input client state so WaitMessage starts fresh, exactly like
       the reference harness driving a single wait on a freshly-set-up client.
       Feed the raw bytes verbatim as the socket stream (same byte->API mapping
       as the reference harness). */

    /* Feed source for recv callback */
    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos = 0;

    /* Reset message/packet parsing state */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    g_client.packet.stat = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.read.pos = 0;
    g_client.read.len = 0;
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    try {
        /* Primary anchor path: drive the raw bytes through the full decode
           dispatch. This reaches MqttDecode_Disconnect / MqttDecode_ConnectAck
           / etc. depending on the packet-type nibble in the first byte, and
           then MqttDecode_Props -> MqttDecode_Vbi. The overread fires inside
           decode, before any teardown. */
        (void)MqttClient_WaitMessage(&g_client, 1000);
    } catch (...) {
        return 0;
    }

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Per-input network feeder state. The library's recv callback pulls bytes
 * from here; this is exactly how the reference harness streams the PoC. */
struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FeedState* fs = static_cast<FeedState*>(context);
    if (fs == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (fs->pos >= fs->size) {
        /* No more bytes - emulate a closed/errored connection so the read
         * loop terminates instead of blocking. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = fs->size - fs->pos;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, fs->data + fs->pos, n);
    fs->pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Library message callback (publish). Must not crash; just consume. */
static int mqtt_msg_cb(MqttClient* client, MqttMessage* message,
                       byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

/* Persistent, library-owned state. Initialised once; the client owns rx_buf /
 * tx_buf for the whole process lifetime so we never free what it owns. */
struct Harness {
    MqttClient client;
    MqttNet    net;
    byte*      tx_buf;
    byte*      rx_buf;
    int        tx_len;
    int        rx_len;
    FeedState  feed;
    bool       inited;
};

static Harness g_h;

static bool ensure_init(void)
{
    if (g_h.inited) return true;

    memset(&g_h, 0, sizeof(g_h));

    g_h.tx_len = 4096;
    g_h.rx_len = 4096;
    g_h.tx_buf = (byte*)malloc(g_h.tx_len);
    g_h.rx_buf = (byte*)malloc(g_h.rx_len);
    if (g_h.tx_buf == nullptr || g_h.rx_buf == nullptr) {
        return false;
    }

    memset(&g_h.net, 0, sizeof(g_h.net));
    g_h.net.connect    = mqtt_connect_cb;
    g_h.net.read       = mqtt_recv_cb;
    g_h.net.write      = mqtt_write_cb;
    g_h.net.disconnect = mqtt_disconnect_cb;
    g_h.net.context    = &g_h.feed;

    int rc = MqttClient_Init(&g_h.client, &g_h.net, mqtt_msg_cb,
                             g_h.tx_buf, g_h.tx_len,
                             g_h.rx_buf, g_h.rx_len,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

#ifdef WOLFMQTT_V5
    /* v5 so property blocks (the crash region) are decoded. */
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_h.inited = true;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (!ensure_init()) {
        return 0;
    }
    if (size == 0) {
        return 0;
    }

    /* Reset the net feeder with the raw fuzz bytes. This matches the reference
     * harness's byte-to-API mapping: the PoC bytes are streamed verbatim
     * through the recv callback, so MqttPacket_Read assembles the exact same
     * MQTT frame and MqttClient_DecodePacket dispatches on the packet type
     * nibble carried in data[0]. The PoC's 0x40 selects DISCONNECT; mutated
     * inputs with 0x3x select PUBLISH -> MqttDecode_Publish (H3), our target
     * route into MqttDecode_Props / MqttDecode_Vbi. */
    g_h.feed.data = data;
    g_h.feed.size = size;
    g_h.feed.pos  = 0;

    /* Reset per-message/packet parse state so each input starts clean.
     * These are the public struct members used to drive a fresh read. */
    g_h.client.packet.stat    = MQTT_PK_BEGIN;
    g_h.client.packet.buf_len = 0;
    g_h.client.read.pos       = 0;
    g_h.client.read.len       = 0;
    memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));
    g_h.client.msg.stat = MQTT_MSG_BEGIN;

    /* Drive the decode region via the public entry point. This is the route
     * that reaches MqttClient_WaitMessage_ex -> MqttClient_WaitType ->
     * MqttClient_DecodePacket -> MqttDecode_Publish/Disconnect ->
     * MqttDecode_Props -> MqttDecode_Vbi. The library owns everything it
     * decodes into client->msg; we never free union members ourselves. */
    (void)MqttClient_WaitMessage(&g_h.client, 100 /* timeout_ms */);

    /* Do NOT call MqttProps_Free on client->msg union members here: which
     * union arm (publish/disconnect/connect_ack/publish_resp/auth) is valid
     * depends on the decoded packet type, and freeing the wrong arm treats
     * non-pointer data as a property list. Leave ownership to the library. */

    return 0;
}
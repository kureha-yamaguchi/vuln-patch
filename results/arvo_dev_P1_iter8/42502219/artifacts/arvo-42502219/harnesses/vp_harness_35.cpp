#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

namespace {

struct FeedCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FeedCtx g_feed;

int my_connect(void* ctx, const char* host, word16 port, int timeout_ms) {
    (void)ctx; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int my_recv(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = g_feed.size - g_feed.pos;
    if (avail == 0) {
        /* no more data: signal error so the read loop stops */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

int my_write(void* ctx, const byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)buf; (void)timeout_ms;
    return buf_len;
}

int my_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

int msg_cb(MqttClient* client, MqttMessage* message, byte new_msg, byte complete) {
    (void)client; (void)message; (void)new_msg; (void)complete;
    return MQTT_CODE_SUCCESS;
}

#define RXBUF_SZ 2048
#define TXBUF_SZ 2048

static byte g_rx[RXBUF_SZ];
static byte g_tx[TXBUF_SZ];

/* Run one decode pass over the given byte stream through the public
 * MqttClient_WaitMessage path. A fresh client/net is built each call so
 * no stale property list is ever carried into a teardown path. */
static void run_pass(const uint8_t* bytes, size_t len) {
    if (len == 0) return;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = my_connect;
    net.read = my_recv;
    net.write = my_write;
    net.disconnect = my_disconnect;
    net.context = nullptr;

    if (MqttClient_Init(&client, &net, msg_cb, g_tx, TXBUF_SZ,
                        g_rx, RXBUF_SZ, 1000) != MQTT_CODE_SUCCESS) {
        return;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_feed.data = bytes;
    g_feed.size = len;
    g_feed.pos = 0;

    try {
        (void)MqttClient_WaitMessage(&client, 1000);
    } catch (...) {
    }
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 65535) return 0;

    /* Anchor pass: feed the PoC bytes to the API exactly as the reference
     * harness does (raw stream through the recv callback). The PoC's first
     * byte 0x40 => DISCONNECT, driving MqttDecode_Disconnect -> Props -> Vbi. */
    run_pass(data, size);

    /* Exploration pass (H2): build the CONNACK container around the same
     * fuzz bytes. Force the fixed-header packet-type nibble to CONNACK
     * (0x20) so MqttClient_DecodePacket dispatches to MqttDecode_ConnectAck
     * -> MqttDecode_Props -> MqttDecode_Vbi. All length/property fields
     * (remaining-length VBI, connack flags, reason, props_len VBI and the
     * property bytes) remain fuzzer-owned and unclamped. */
    {
        uint8_t* copy = (uint8_t*)malloc(size);
        if (copy) {
            memcpy(copy, data, size);
            /* preserve the low nibble (flags) of the first byte, set type */
            copy[0] = (uint8_t)((MQTT_PACKET_TYPE_CONNECT_ACK << 4) |
                                (data[0] & 0x0F));
            run_pass(copy, size);
            free(copy);
        }
    }

    return 0;
}
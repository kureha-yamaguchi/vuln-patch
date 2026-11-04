#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Per-input recv state: serve the fuzz bytes to MqttPacket_Read */
namespace {
struct RecvState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};
RecvState g_recv;

int my_connect(void* ctx, const char* host, word16 port, int tmo) {
    (void)ctx; (void)host; (void)port; (void)tmo;
    return MQTT_CODE_SUCCESS;
}

int my_recv(void* ctx, byte* buf, int buf_len, int tmo) {
    (void)ctx; (void)tmo;
    if (buf_len <= 0) return 0;
    size_t avail = (g_recv.pos < g_recv.size) ? (g_recv.size - g_recv.pos) : 0;
    if (avail == 0) {
        /* Signal end-of-data so MqttPacket_Read stops looping */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_recv.data + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

int my_write(void* ctx, const byte* buf, int buf_len, int tmo) {
    (void)ctx; (void)buf; (void)tmo;
    return buf_len;
}

int my_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

int msg_cb(MqttClient* client, MqttMessage* msg, byte new_msg, byte done) {
    (void)client; (void)msg; (void)new_msg; (void)done;
    return MQTT_CODE_SUCCESS;
}

/* static singletons reused across inputs; buffers owned by the client */
bool g_init = false;
MqttClient g_client;
MqttNet    g_net;
static byte g_tx_buf[4096];
static byte g_rx_buf[4096];

bool Initialize() {
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect = my_connect;
    g_net.read = my_recv;
    g_net.write = my_write;
    g_net.disconnect = my_disconnect;
    g_net.context = &g_recv;

    int rc = MqttClient_Init(&g_client, &g_net, msg_cb,
                             g_tx_buf, (int)sizeof(g_tx_buf),
                             g_rx_buf, (int)sizeof(g_rx_buf),
                             1000);
    if (rc != MQTT_CODE_SUCCESS) return false;

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
    return true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;

    if (!g_init) {
        if (!Initialize()) {
            return 0;
        }
        g_init = true;
    }

    /* Reset per-input recv stream with the raw fuzz bytes (byte-for-byte,
       same mapping as the reference harness: fed through the recv callback
       into MqttPacket_Read / MqttClient_DecodePacket). */
    g_recv.data = data;
    g_recv.size = size;
    g_recv.pos  = 0;

    /* Reset the message/packet parse state so each input starts fresh. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    memset(&g_client.packet, 0, sizeof(g_client.packet));
    g_client.read.pos = 0;
    g_client.read.len = 0;
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    try {
        /* Primary route: let the client read & decode a packet from the
           fuzz-controlled stream. The fixed-header type byte in the input
           selects the decoder: 0x20 -> CONNACK (H2: MqttDecode_ConnectAck
           -> MqttDecode_Props -> MqttDecode_Vbi), 0xE0 -> DISCONNECT (PoC),
           0x30 -> PUBLISH, etc. All of these flow through the same v5
           property decode that the root cause lives in. */
        (void)MqttClient_WaitMessage(&g_client, 1000);
    } catch (...) {
        return 0;
    }

    /* Explore: re-drive the same bytes a second time via WaitMessage_ex
       with the message object, after resetting parse state, so repeated /
       re-entrant decode of the same property block is exercised too. */
    g_recv.pos = 0;
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    memset(&g_client.packet, 0, sizeof(g_client.packet));
    g_client.read.pos = 0;
    g_client.read.len = 0;

    try {
        (void)MqttClient_WaitMessage_ex(&g_client, &g_client.msg, 1000);
    } catch (...) {
        return 0;
    }

    return 0;
}
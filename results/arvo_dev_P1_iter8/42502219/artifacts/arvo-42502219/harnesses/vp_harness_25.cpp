#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

#ifndef MAX_BUFFER_SIZE
#define MAX_BUFFER_SIZE 4096
#endif

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t off;
};

FuzzState g_state;

MqttClient g_client;
MqttNet    g_net;
byte       g_tx_buf[MAX_BUFFER_SIZE];
byte       g_rx_buf[MAX_BUFFER_SIZE];
bool       g_inited = false;

int mqtt_connect_cb(void* context, const char* host, word16 port,
                    int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remain = g_state.size - g_state.off;
    if (remain == 0) {
        /* No more data: signal error to stop the read loop */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;
    memcpy(buf, g_state.data + g_state.off, n);
    g_state.off += n;
    return (int)n;
}

int mqtt_write_cb(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

int msg_cb(MqttClient* client, MqttMessage* message, byte new_msg,
           byte complete) {
    (void)client; (void)message; (void)new_msg; (void)complete;
    return MQTT_CODE_SUCCESS;
}

bool init_once() {
    if (g_inited)
        return true;

    memset(&g_net, 0, sizeof(g_net));
    g_net.connect    = mqtt_connect_cb;
    g_net.read       = mqtt_recv_cb;
    g_net.write      = mqtt_write_cb;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context    = nullptr;

    memset(&g_client, 0, sizeof(g_client));

    int rc = MqttClient_Init(&g_client, &g_net, msg_cb,
                             g_tx_buf, (int)sizeof(g_tx_buf),
                             g_rx_buf, (int)sizeof(g_rx_buf),
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

    g_inited = true;
    return true;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0)
        return 0;

    try {
        if (!init_once())
            return 0;

        /* Reset only the parse-state fields the wait loop depends on.
         * client->msg top is MqttMsgStat; MQTT_MSG_BEGIN == 0. */
        memset(&g_client.msg, 0, sizeof(g_client.msg));
        g_client.packet.buf_len = 0;
        g_client.packet.stat = (MqttPacketStat_t)0;
        g_client.read.pos = 0;
        g_client.read.len = 0;

        /* Select protocol level v5 so CONNACK/DISCONNECT property parsing
         * runs. The PoC's first byte (0x40 -> type 4 = PUBLISH_ACK path is
         * unused here; 0x20 = CONNACK). We keep the raw bytes verbatim; the
         * fuzzer owns the fixed header type and all length/property fields. */
        g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

        /* Feed the fuzz bytes verbatim through the recv callback, exactly
         * as the reference harness does. */
        g_state.data = data;
        g_state.size = size;
        g_state.off  = 0;

        (void)MqttClient_WaitMessage(&g_client, 1000);

        /* Explore: drive the same bytes again through a second wait so a
         * partially-consumed buffer re-enters the decode path. */
        if (g_state.off < g_state.size) {
            memset(&g_client.msg, 0, sizeof(g_client.msg));
            g_client.packet.buf_len = 0;
            g_client.packet.stat = (MqttPacketStat_t)0;
            (void)MqttClient_WaitMessage(&g_client, 1000);
        }
    } catch (...) {
        return 0;
    }

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/*
 * H2: MqttClient_Ping_ex sibling of the Unsubscribe heap-buffer-overflow.
 *
 * Route: Connect -> MqttClient_Ping_ex(client, heap MqttPing*).
 * MqttPing is the smallest of the "ack"-family packet objects, yet it is
 * handed to MqttClient_WaitType as packet_obj. The fuzzer owns the reply
 * fixed-header type nibble, so any non-PINGRESP type (SUBACK, PUBLISH,
 * CONNACK, PUBACK-family) gets matched and MqttClient_DecodePacket casts
 * the small MqttPing object up to the larger struct. Its first write
 * (p_xxx->protocol_level = client->protocol_level) and the subsequent
 * MqttDecode_* writes then land past the end of the heap MqttPing.
 *
 * We drive the reply bytes straight from the fuzz input (same bytes->network
 * mapping as the reference harness: the recv callback hands library the raw
 * fuzz bytes, no re-encoding). The fixed-header type nibble and packet_id
 * are controlled by the fuzzer and left unclamped.
 */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = (g_state.pos < g_state.size) ? (g_state.size - g_state.pos)
                                                : 0;
    if (avail == 0) {
        /* No more bytes: signal network error so the library stops cleanly. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Swallow all outgoing bytes successfully. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a couple of control bytes plus a reply body. */
    if (size < 4) {
        return 0;
    }

    /*
     * Carve one control byte to pick protocol level (v3.1.1 vs v5), which
     * gates the protocol_level write and props decode branch in DecodePacket.
     * Leave the rest as the raw network reply so the fuzzer owns the reply
     * fixed-header type nibble and packet_id.
     */
    uint8_t ctrl = data[0];
    const uint8_t* reply = data + 1;
    size_t reply_size = size - 1;

    g_state.data = reply;
    g_state.size = reply_size;
    g_state.pos = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = nullptr;

    const int buf_len = 1024;
    byte* tx_buf = (byte*)malloc(buf_len);
    byte* rx_buf = (byte*)malloc(buf_len);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, nullptr,
                             tx_buf, buf_len,
                             rx_buf, buf_len,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Select protocol level from control byte; both branches explore. */
    client.protocol_level = (ctrl & 0x1) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                         : MQTT_CONNECT_PROTOCOL_LEVEL_4;
#else
    (void)ctrl;
#endif

    /*
     * Allocate the small MqttPing on the heap so that any over-write by
     * DecodePacket (casting it to a larger struct) is flagged by ASan as a
     * heap-buffer-overflow, exactly mirroring the original PoC's heap
     * MqttUnsubscribe/ack allocation.
     */
    MqttPing* ping = (MqttPing*)malloc(sizeof(MqttPing));
    if (ping == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(ping, 0, sizeof(MqttPing));

    /*
     * Drive directly into the ping keep-alive path. The encode/write of the
     * PINGREQ goes through our write callback (which succeeds), the state
     * advances to MQTT_MSG_WAIT, and then MqttClient_WaitType reads the
     * fuzzer-fed reply via mqtt_recv_cb. Whatever type nibble the fuzzer
     * supplies gets decoded into the tiny MqttPing object.
     */
    (void)MqttClient_Ping_ex(&client, ping);

    free(ping);
    free(tx_buf);
    free(rx_buf);
    return 0;
}
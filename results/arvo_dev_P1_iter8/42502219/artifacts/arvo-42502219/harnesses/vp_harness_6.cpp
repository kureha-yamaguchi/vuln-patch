#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

#define RXBUF_SZ 4096
#define TXBUF_SZ 4096

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remaining = g_state.size - g_state.pos;
    if (remaining == 0) {
        /* Nothing left: report error so client stops reading */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static void fuzz_msg_cb_impl(MqttClient* client, MqttMessage* msg,
                             byte msg_new, byte msg_done) {
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
}

static int fuzz_msg_cb(MqttClient* client, MqttMessage* msg,
                       byte msg_new, byte msg_done) {
    fuzz_msg_cb_impl(client, msg, msg_new, msg_done);
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;

    g_state.data = data;
    g_state.size = size;
    g_state.pos = 0;

    static byte* rx_buf = nullptr;
    static byte* tx_buf = nullptr;
    if (rx_buf == nullptr) {
        rx_buf = (byte*)malloc(RXBUF_SZ);
        tx_buf = (byte*)malloc(TXBUF_SZ);
        if (rx_buf == nullptr || tx_buf == nullptr) {
            return 0;
        }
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

    try {
        int rc = MqttClient_Init(&client, &net, fuzz_msg_cb,
                                 tx_buf, TXBUF_SZ,
                                 rx_buf, RXBUF_SZ,
                                 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            return 0;
        }

#ifdef WOLFMQTT_V5
        /* Explore the MQTT v5 property-decoding paths (CONNACK, etc.) */
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        /* reset message state so WaitMessage starts clean */
        memset(&client.msg, 0, sizeof(client.msg));

        /* Drive the parser with the fuzz bytes verbatim.
         * MqttClient_WaitMessage -> WaitMessage_ex -> WaitType ->
         * MqttPacket_Read (fills rx_buf from fuzz_recv) ->
         * MqttClient_DecodePacket, which dispatches by the packet type
         * byte in the stream: 0x20 -> MqttDecode_ConnectAck -> MqttDecode_Props
         * -> MqttDecode_Vbi (the H2 route), 0x40 -> MqttDecode_PublishResp,
         * 0xE0 -> MqttDecode_Disconnect (the original PoC route), etc. */
        (void)MqttClient_WaitMessage(&client, 1000);

        /* Drive a second time to exercise re-entrant / multi-packet parse
         * of any remaining bytes along the same property paths. */
        if (g_state.pos < g_state.size) {
            memset(&client.msg, 0, sizeof(client.msg));
            client.packet.stat = MQTT_PK_BEGIN;
            (void)MqttClient_WaitMessage(&client, 1000);
        }
    } catch (...) {
        return 0;
    }

    return 0;
}
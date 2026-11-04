#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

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
    size_t remain = g_state.size - g_state.pos;
    if (remain == 0) {
        /* Signal error/EOF so the read loop terminates instead of spinning */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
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

static int msg_cb(MqttClient* client, MqttMessage* message, byte msg_new,
                  byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

#define RX_BUF_SZ 1024
#define TX_BUF_SZ 1024

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;

    /* Per-call client + buffers; keeps state clean between inputs. */
    static MqttClient client;
    static MqttNet net;
    static byte rx_buf[RX_BUF_SZ];
    static byte tx_buf[TX_BUF_SZ];

    g_state.data = data;
    g_state.size = size;
    g_state.pos = 0;

    try {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));
        memset(rx_buf, 0, sizeof(rx_buf));
        memset(tx_buf, 0, sizeof(tx_buf));

        net.connect = fuzz_connect;
        net.read = fuzz_recv;
        net.write = fuzz_write;
        net.disconnect = fuzz_disconnect;
        net.context = nullptr;

        int rc = MqttClient_Init(&client, &net, msg_cb,
                                 tx_buf, TX_BUF_SZ,
                                 rx_buf, RX_BUF_SZ,
                                 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            return 0;
        }

#ifdef WOLFMQTT_V5
        /* Ensure v5 property decode paths (CONNACK/DISCONNECT props) active */
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        /* Drive the wait/read/decode path exactly like the reference harness:
         * the fuzz bytes are served through the recv callback, and the packet
         * type (and hence whether we land in MqttDecode_Disconnect,
         * MqttDecode_ConnectAck, MqttDecode_Publish, ...) is decided by the
         * bytes themselves. This anchors the recorded PoC and lets mutations
         * steer into the CONNACK property decoder (type 0x20). */
        (void)MqttClient_WaitMessage(&client, 1000);

    } catch (...) {
        return 0;
    }

    return 0;
}
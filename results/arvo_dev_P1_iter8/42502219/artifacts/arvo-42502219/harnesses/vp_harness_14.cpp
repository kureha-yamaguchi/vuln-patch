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

static int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = g_state.size - g_state.pos;
    if (remain == 0) {
        return MQTT_CODE_ERROR_NETWORK; /* no more data */
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb(MqttClient* client, MqttMessage* message, byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;

    static byte tx_buf[2048];
    static byte rx_buf[2048];

    MqttClient client;
    MqttNet net;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &g_state;

    g_state.data = data;
    g_state.size = size;
    g_state.pos = 0;

    try {
        int rc = MqttClient_Init(&client, &net, msg_cb,
                                 tx_buf, (int)sizeof(tx_buf),
                                 rx_buf, (int)sizeof(rx_buf),
                                 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            return 0;
        }

#ifdef WOLFMQTT_V5
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        /* Drive the generic wait path: MqttClient_WaitMessage ->
         * MqttClient_WaitType -> MqttPacket_Read (fed by fuzz_recv) ->
         * MqttClient_DecodePacket -> type-specific decoder ->
         * MqttDecode_Props -> MqttDecode_Vbi.
         *
         * The first byte of the input selects the MQTT control packet
         * type, so the PoC's own bytes drive the DISCONNECT path while
         * mutations reach CONNACK (0x20), PUBLISH, PUBACK, AUTH, etc.,
         * exercising every v5 property decoder (H2 + siblings). */
        for (int i = 0; i < 8; i++) {
            rc = MqttClient_WaitMessage(&client, 1000);
            if (rc < 0) break;
            if (g_state.pos >= g_state.size) break;
        }
    } catch (...) {
        return 0;
    }

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// Global feed buffer for the recv callback
static const uint8_t* g_data = nullptr;
static size_t g_size = 0;
static size_t g_pos = 0;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = (g_pos < g_size) ? (g_size - g_pos) : 0;
    if (remain == 0) {
        /* No more data: signal error so the client stops instead of looping */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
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

static int msg_cb(MqttClient* client, MqttMessage* message, byte new_msg,
                  byte msg_done) {
    (void)client; (void)message; (void)new_msg; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

#define TX_BUF_SZ 1024
#define RX_BUF_SZ 1024

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;

    static byte tx_buf[TX_BUF_SZ];
    static byte rx_buf[RX_BUF_SZ];

    MqttClient client;
    MqttNet net;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &client;

    try {
        int rc = MqttClient_Init(&client, &net, msg_cb,
                                 tx_buf, TX_BUF_SZ,
                                 rx_buf, RX_BUF_SZ,
                                 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            return 0;
        }
    } catch (...) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property-decode path is taken for CONNACK/DISCONNECT etc. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Feed the raw bytes (the PoC) directly to the recv callback. This keeps
       the exact byte-to-socket mapping the reference harness uses: the first
       header byte selects the packet type (DISCONNECT, CONNACK, PUBLISH, ...),
       remaining-length and the v5 property block are all attacker-controlled. */
    g_data = data;
    g_size = size;
    g_pos  = 0;

    try {
        /* Drives MqttClient_WaitType -> MqttPacket_Read -> MqttClient_DecodePacket
           -> MqttDecode_* -> MqttDecode_Props -> MqttDecode_Vbi.
           The packet type byte determines which v5 property decoder (CONNACK,
           DISCONNECT, PUBLISH, PUBACK, AUTH, UNSUBACK) is reached — exercising
           H2 (CONNACK) and its siblings as the fuzzer mutates byte 0. */
        MqttClient_WaitMessage(&client, 1000);
    } catch (...) {
        return 0;
    }

    return 0;
}
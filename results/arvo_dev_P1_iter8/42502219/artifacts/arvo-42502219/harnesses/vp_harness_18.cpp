#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Feed buffer serving the recv callback */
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
    if (buf_len <= 0)
        return 0;
    size_t remain = (g_pos < g_size) ? (g_size - g_pos) : 0;
    if (remain == 0) {
        /* No more data: signal error so the client stops looping */
        return MQTT_CODE_ERROR_NETWORK;
    }
    int n = buf_len;
    if ((size_t)n > remain)
        n = (int)remain;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return n;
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

static int msg_cb_dummy(MqttClient* client, MqttMessage* message,
                        byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

/* Buffers kept static so the library may hold them across calls */
#define FUZZ_BUF_SZ 4096
static byte g_tx_buf[FUZZ_BUF_SZ];
static byte g_rx_buf[FUZZ_BUF_SZ];

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0)
        return 0;

    g_data = data;
    g_size = size;
    g_pos = 0;

    MqttClient client;
    MqttNet net;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = nullptr;

    int rc = MqttClient_Init(&client, &net, msg_cb_dummy,
                             g_tx_buf, FUZZ_BUF_SZ,
                             g_rx_buf, FUZZ_BUF_SZ,
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return 0;

#ifdef WOLFMQTT_V5
    /* Ensure v5 property parsing path is exercised */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the wait loop: each call reads a packet from the fuzz-provided
     * recv stream, decodes the fixed header and dispatches to the type
     * specific decoder (CONNACK -> MqttDecode_ConnectAck -> MqttDecode_Props
     * -> MqttDecode_Vbi, among others). The PoC bytes flow unchanged into
     * recv exactly as the reference harness feeds them. */
    for (int i = 0; i < 16; i++) {
        /* Reset packet parse state so each iteration starts fresh */
        client.msg.publish.stat.read = (MqttMsgStat)0;

        rc = MqttClient_WaitMessage(&client, 1000);
        if (rc == MQTT_CODE_ERROR_NETWORK || rc == MQTT_CODE_ERROR_TIMEOUT)
            break;
        if (g_pos >= g_size)
            break;
    }

    return 0;
}
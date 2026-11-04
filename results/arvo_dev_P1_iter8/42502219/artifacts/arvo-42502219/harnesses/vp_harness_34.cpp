#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

static bool g_init = false;
static MqttClient g_client;
static MqttNet g_net;
static byte g_tx_buf[4096];
static byte g_rx_buf[4096];

/* feed buffer state */
static const uint8_t* g_data = nullptr;
static size_t g_size = 0;
static size_t g_off = 0;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = (g_off < g_size) ? (g_size - g_off) : 0;
    if (remain == 0) {
        /* no more data: signal error so read loop terminates */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_data + g_off, n);
    g_off += n;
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

static bool do_init(void) {
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect = fuzz_connect;
    g_net.read = fuzz_recv;
    g_net.write = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context = nullptr;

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

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    if (!g_init) {
        if (!do_init()) return 0;
        g_init = true;
    }

    /* Reset per-input client message/packet state so each run is fresh,
       mirroring the MQTT_MSG_BEGIN reset in the reference harness. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    memset(&g_client.packet, 0, sizeof(g_client.packet));
    g_client.read.pos = 0;
    g_client.read.len = 0;
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Feed raw bytes exactly as the reference harness does: the fuzz
       input is the socket byte stream that MqttPacket_Read consumes into
       client->rx_buf. No re-encoding, no prefix, no byte translation. */
    g_data = data;
    g_size = size;
    g_off = 0;

    try {
        /* Primary anchor: drive the raw PoC bytes straight into the
           wait/decode path. For the PoC (first byte 0x40 = DISCONNECT)
           this reproduces the original route; for CONNACK-shaped
           mutations (0x20) MqttClient_DecodePacket dispatches to
           MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi
           which is the assigned H2 sibling site. */
        (void)MqttClient_WaitMessage(&g_client, 1000);
    } catch (...) {
        return 0;
    }

    return 0;
}
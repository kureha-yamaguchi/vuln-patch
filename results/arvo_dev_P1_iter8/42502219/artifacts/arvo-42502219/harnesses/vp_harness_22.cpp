#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// ---- recv context: feeds fuzz bytes to the client's socket reads ----
struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzCtx g_ctx;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    FuzzCtx* c = &g_ctx;
    if (c->pos >= c->size) {
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t remain = c->size - c->pos;
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    if (n == 0) {
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    memcpy(buf, c->data + c->pos, n);
    c->pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb(MqttClient* client, MqttMessage* message, byte msg_new,
                  byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

// Persistent library objects, initialized once.
static bool g_init = false;
static MqttClient g_client;
static MqttNet g_net;
static byte* g_tx_buf = nullptr;
static byte* g_rx_buf = nullptr;

#define BUF_SZ 1024

static bool Initialize(void) {
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_tx_buf = (byte*)malloc(BUF_SZ);
    g_rx_buf = (byte*)malloc(BUF_SZ);
    if (!g_tx_buf || !g_rx_buf) return false;

    g_net.connect = mqtt_connect_cb;
    g_net.read = mqtt_recv_cb;
    g_net.write = mqtt_write_cb;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context = &g_ctx;

    int rc = MqttClient_Init(&g_client, &g_net, msg_cb,
                             g_tx_buf, BUF_SZ,
                             g_rx_buf, BUF_SZ,
                             1000);
    if (rc != MQTT_CODE_SUCCESS) return false;

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
    return true;
}

// Reset per-message state so each WaitMessage starts clean.
static void ResetState(void) {
    // Reset msg object state (MqttObject union; all stat fields are
    // MqttMsgStat at the top of each sub-struct).
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    // Reset the packet reader state machine.
    memset(&g_client.packet, 0, sizeof(g_client.packet));
    memset(&g_client.read, 0, sizeof(g_client.read));
    memset(&g_client.write, 0, sizeof(g_client.write));
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;

    if (!g_init) {
        if (!Initialize()) {
            return 0;
        }
        g_init = true;
    }

    // ---- ANCHOR: feed the raw PoC bytes exactly as the reference harness ----
    // The reference harness drives MqttClient_WaitMessage, which reads from the
    // network via the recv callback. We hand the client the full fuzz buffer,
    // byte-for-byte, no prefix consumed, no re-encoding. This lets the PoC
    // (which starts with an MQTT fixed header) reach MqttClient_DecodePacket
    // and whichever MqttDecode_* parser the type byte selects.
    g_ctx.data = data;
    g_ctx.size = size;
    g_ctx.pos = 0;

    ResetState();

    try {
        int rc = MqttClient_WaitMessage(&g_client, 1000);
        (void)rc;
    } catch (...) {
        return 0;
    }

    // ---- EXPLORE (H2): re-drive the same byte stream a second time. Mutations
    // that place a CONNACK (0x20) fixed header at the front will route through
    // MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi, exercising
    // the parallel v5 property decoder named in hypothesis H2. We also re-feed
    // the buffer so a second packet (if the first was short) is parsed from a
    // fresh state, varying the entry parser the fuzzer discovers.
    g_ctx.data = data;
    g_ctx.size = size;
    g_ctx.pos = 0;
    ResetState();

    try {
        int rc = MqttClient_WaitMessage(&g_client, 1000);
        (void)rc;
    } catch (...) {
        return 0;
    }

    return 0;
}
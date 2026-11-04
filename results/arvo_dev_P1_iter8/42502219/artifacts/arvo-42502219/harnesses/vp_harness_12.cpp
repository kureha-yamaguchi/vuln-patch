#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Global feed buffer for the recv callback */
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
    if (g_pos >= g_size) {
        /* no more data */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t remain = g_size - g_pos;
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

static int msg_cb_dummy(MqttClient* client, MqttMessage* message,
                        byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

#define RXTX_SZ 4096

/* Run one decode pass over the provided bytes via the real public API. */
static void run_pass(const uint8_t* bytes, size_t len) {
    static byte tx_buf[RXTX_SZ];
    static byte rx_buf[RXTX_SZ];

    MqttClient client;
    MqttNet net;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &client;

    int rc = MqttClient_Init(&client, &net, msg_cb_dummy,
                             tx_buf, RXTX_SZ, rx_buf, RXTX_SZ,
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* point recv feed at this input */
    g_data = bytes;
    g_size = len;
    g_pos = 0;

    try {
        MqttClient_WaitMessage(&client, 1000);
    } catch (...) {
        /* swallow */
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;
    if (size > RXTX_SZ) size = RXTX_SZ;

    /* ANCHOR: feed the PoC bytes verbatim, exactly as the reference
       harness does, so the recorded PoC still drives the same decode
       path (MqttClient_WaitMessage -> DecodePacket -> ... -> Vbi). */
    try {
        run_pass(data, size);
    } catch (...) {
        return 0;
    }

    /* EXPLORE (H2): force the fixed-header packet type to CONNACK (0x20)
       so the dispatcher takes MqttDecode_ConnectAck -> MqttDecode_Props
       -> MqttDecode_Vbi, a distinct caller of the same property decoder
       that the DISCONNECT fix need not have hardened. The remaining
       bytes (remaining-length VBI, ack flags, reason code, props_len VBI,
       property identifiers and data) stay owned by the fuzzer. */
    {
        uint8_t* copy = (uint8_t*)malloc(size);
        if (copy != nullptr) {
            memcpy(copy, data, size);
            copy[0] = 0x20; /* CONNACK fixed header */
            try {
                run_pass(copy, size);
            } catch (...) {
                /* swallow */
            }
            free(copy);
        }
    }

    return 0;
}
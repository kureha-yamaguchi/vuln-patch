#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// ---- feed buffer for recv ----
static const uint8_t* g_data = nullptr;
static size_t g_size = 0;
static size_t g_off = 0;

static int fuzz_connect(void *context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void *context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = (g_off < g_size) ? (g_size - g_off) : 0;
    if (remain == 0) {
        /* signal error/timeout so the read loop stops */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_data + g_off, n);
    g_off += n;
    return (int)n;
}

static int fuzz_write(void *context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void *context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb(MqttClient *client, MqttMessage *message,
                  byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

#define RXBUF_SZ  2048
#define TXBUF_SZ  2048

static bool g_init = false;
static MqttClient g_client;
static MqttNet    g_net;
static byte       g_rx[RXBUF_SZ];
static byte       g_tx[TXBUF_SZ];

static bool ensure_init(void) {
    if (g_init) return true;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect = fuzz_connect;
    g_net.read    = fuzz_recv;
    g_net.write   = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context = &g_client;

    int rc = MqttClient_Init(&g_client, &g_net, msg_cb,
                             g_tx, TXBUF_SZ, g_rx, RXBUF_SZ, 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_init = true;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;

    try {
        if (!ensure_init()) return 0;

        /* Reset per-input read/parse state so the PoC bytes reach the
         * decoder fresh each time. */
        g_off = 0;
        g_data = data;
        g_size = size;

        /* reset the message object and packet read state */
        memset(&g_client.msg, 0, sizeof(g_client.msg));
        memset(&g_client.read, 0, sizeof(g_client.read));
        memset(&g_client.packet, 0, sizeof(g_client.packet));
        g_client.packet.stat = MQTT_PK_BEGIN;
#ifdef WOLFMQTT_V5
        g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        /* Anchor route: drive the raw fuzz bytes straight through the
         * read/decode path. MqttClient_DecodePacket dispatches on the
         * first byte's packet type, so the PoC's own 0x40 (DISCONNECT)
         * reaches MqttDecode_Disconnect, while a 0x20 first byte selects
         * MqttDecode_ConnectAck (H2). Both end in MqttDecode_Props ->
         * MqttDecode_Vbi. */
        (void)MqttClient_WaitMessage(&g_client, 1000);

        /* Exploration: re-drive a second message from a different offset
         * so continuation / re-entrant parsing of the same bytes is
         * exercised as a CONNACK-shaped container. */
        if (size >= 3) {
            g_off = 0;
            memset(&g_client.msg, 0, sizeof(g_client.msg));
            memset(&g_client.read, 0, sizeof(g_client.read));
            memset(&g_client.packet, 0, sizeof(g_client.packet));
            g_client.packet.stat = MQTT_PK_BEGIN;

            /* Splice a CONNACK fixed header (0x20) in front of the fuzz
             * payload so the decoder takes the ConnectAck branch while the
             * remaining-length / props_len / property bytes come straight
             * from the fuzz input (H2 container). */
            byte alt[RXBUF_SZ];
            size_t body = size;
            if (body > RXBUF_SZ - 1) body = RXBUF_SZ - 1;
            alt[0] = 0x20; /* CONNACK */
            memcpy(alt + 1, data, body);
            size_t altlen = body + 1;

            g_data = alt;
            g_size = altlen;
            g_off = 0;

            (void)MqttClient_WaitMessage(&g_client, 1000);

            g_data = data;
            g_size = size;
        }
    } catch (...) {
        return 0;
    }

    return 0;
}
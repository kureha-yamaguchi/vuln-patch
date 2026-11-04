#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

static MqttClient g_client;
static MqttNet    g_net;
static bool       g_inited = false;

static uint8_t  g_tx_buf[4096];
static uint8_t  g_rx_buf[4096];

/* per-input feed state */
static const uint8_t* g_data = nullptr;
static size_t         g_size = 0;
static size_t         g_off  = 0;

static int my_connect(void* ctx, const char* host, word16 port, int t) {
    (void)ctx; (void)host; (void)port; (void)t;
    return MQTT_CODE_SUCCESS;
}

static int my_recv(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    if (g_off >= g_size) {
        /* no more data: signal error so read loop stops */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = g_size - g_off;
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_data + g_off, n);
    g_off += n;
    return (int)n;
}

static int my_write(void* ctx, const byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int my_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb(MqttClient* client, MqttMessage* msg, byte isNew, byte done) {
    (void)client; (void)msg; (void)isNew; (void)done;
    return MQTT_CODE_SUCCESS;
}

static bool do_init(void) {
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = my_connect;
    g_net.read       = my_recv;
    g_net.write      = my_write;
    g_net.disconnect = my_disconnect;
    g_net.context    = &g_client;

    int rc = MqttClient_Init(&g_client, &g_net, msg_cb,
                             g_tx_buf, (int)sizeof(g_tx_buf),
                             g_rx_buf, (int)sizeof(g_rx_buf),
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;
    if (size > sizeof(g_rx_buf)) return 0;

    if (!g_inited) {
        if (!do_init()) {
            return 0;
        }
        g_inited = true;
    }

    /* Reset per-input feed state */
    g_data = data;
    g_size = size;
    g_off  = 0;

    /* Reset client message/packet state so we start a fresh read each time.
       Zero out msg so no stale property pointers are freed on teardown. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    g_client.packet.buf_len = 0;
    g_client.packet.stat    = (MqttPkStat)0;
    g_client.read.pos       = 0;

    /* Drive MQTT v5 property decoding: CONNACK/PUBLISH/etc. all parse
       a v5 property block when protocol_level == 5. The PoC (0x20/0x40...)
       flows through MqttPacket_Read -> MqttClient_DecodePacket ->
       the type-specific decoder -> MqttDecode_Props -> MqttDecode_Vbi. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    try {
        /* This reads the fuzz bytes via my_recv into rx_buf, then decodes.
           For a v5 CONNACK (0x20) this dispatches to MqttDecode_ConnectAck
           -> MqttDecode_Props -> MqttDecode_Vbi (H2 route). */
        (void)MqttClient_WaitMessage(&g_client, 1000);
    } catch (...) {
        return 0;
    }

    return 0;
}
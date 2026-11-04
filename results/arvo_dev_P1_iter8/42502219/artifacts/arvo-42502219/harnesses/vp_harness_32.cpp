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

static FuzzState g_fs;

static MqttClient g_client;
static MqttNet    g_net;
static byte       g_tx_buf[4096];
static byte       g_rx_buf[4096];
static bool       g_inited = false;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = (g_fs.pos < g_fs.size) ? (g_fs.size - g_fs.pos) : 0;
    if (remain == 0) {
        /* No more data: report error so read loop terminates cleanly */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_fs.data + g_fs.pos, n);
    g_fs.pos += n;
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
                  byte complete) {
    (void)client; (void)message; (void)new_msg; (void)complete;
    return MQTT_CODE_SUCCESS;
}

static bool do_init() {
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = fuzz_connect;
    g_net.read       = fuzz_recv;
    g_net.write      = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context    = &g_fs;

    int rc = MqttClient_Init(&g_client, &g_net, msg_cb,
                             g_tx_buf, (int)sizeof(g_tx_buf),
                             g_rx_buf, (int)sizeof(g_rx_buf),
                             1000);
    if (rc != MQTT_CODE_SUCCESS) return false;

#ifdef WOLFMQTT_V5
    /* Drive the MQTT v5 property-decode path so CONNACK / DISCONNECT /
       PUBLISH etc. reach MqttDecode_Props -> MqttDecode_Vbi. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
    return true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;

    if (!g_inited) {
        if (!do_init()) return 0;
        g_inited = true;
    }

    /* Feed the fuzz bytes verbatim to the recv callback, exactly as the
       reference harness does (no length prefix, no re-encoding). The PoC's
       own first byte (0x40 = DISCONNECT) selects the decoder; mutations can
       select CONNACK (0x20), PUBLISH, PUBACK, AUTH, etc. and exercise the
       same v5 property-length / VBI assumption in those decoders. */
    g_fs.data = data;
    g_fs.size = size;
    g_fs.pos  = 0;

    /* Reset per-call client packet/read state so each input starts fresh
       without re-initializing the whole client. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    g_client.read.pos = 0;
    g_client.read.len = 0;
    g_client.packet.buf_len = 0;
    g_client.packet.stat = (MqttPkStat)0;
    g_client.packet.header_len = 0;
    g_client.packet.remain_len = 0;

    try {
        /* This drives MqttClient_WaitMessage -> WaitType -> MqttPacket_Read
           (fed by fuzz_recv) -> MqttClient_DecodePacket -> the per-type
           v5 decoder -> MqttDecode_Props -> MqttDecode_Vbi. */
        (void)MqttClient_WaitMessage(&g_client, 1000);
    } catch (...) {
        return 0;
    }

    return 0;
}
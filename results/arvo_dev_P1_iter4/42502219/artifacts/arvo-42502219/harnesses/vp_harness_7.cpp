#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- network stream state (fed to recv callback) ---- */
static const uint8_t* g_stream = nullptr;
static size_t g_stream_len = 0;
static size_t g_stream_pos = 0;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_stream_pos < g_stream_len) ? (g_stream_len - g_stream_pos) : 0;
    if (avail == 0) {
        /* No more data: signal error so the client stops looping */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_stream + g_stream_pos, n);
    g_stream_pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context, int error_code) {
    (void)context; (void)error_code;
    return MQTT_CODE_SUCCESS;
}

/* ---- single global initialization ---- */
static bool g_inited = false;
static MqttClient g_client;
static MqttNet g_net;

#define RX_BUF_SZ 4096
#define TX_BUF_SZ 4096
static byte g_rx_buf[RX_BUF_SZ];
static byte g_tx_buf[TX_BUF_SZ];

static void ensure_init(void) {
    if (g_inited) return;

    memset(&g_net, 0, sizeof(g_net));
    g_net.connect = mqtt_connect_cb;
    g_net.read = mqtt_recv_cb;
    g_net.write = mqtt_write_cb;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context = nullptr;

    memset(&g_client, 0, sizeof(g_client));
    MqttClient_Init(&g_client, &g_net, NULL,
                    g_tx_buf, TX_BUF_SZ,
                    g_rx_buf, RX_BUF_SZ,
                    1000 /* cmd_timeout_ms */);

    g_inited = true;
}

/* Reset per-input mutable client state so each run starts fresh. */
static void reset_client_state(void) {
    /* Reset packet/message progress so WaitType starts at MQTT_MSG_BEGIN. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    memset(&g_client.packet, 0, sizeof(g_client.packet));

    /* Reset socket byte counters (field layout: _MqttSk has 'pos','len'). */
    g_client.read.pos = 0;
    g_client.read.len = 0;
    g_client.write.pos = 0;
    g_client.write.len = 0;

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    ensure_init();

    /* ============================================================
     * ANCHOR: feed the raw fuzz bytes to the recv callback exactly
     * as the reference harness does, and drive the generic wait
     * path (WaitMessage -> WaitType(ANY) -> DecodePacket ->
     * MqttDecode_* -> MqttDecode_Props -> MqttDecode_Vbi).
     * The PoC's first byte 0x40 (PUBACK) selects its decoder here.
     * ============================================================ */
    reset_client_state();
    g_stream = data;
    g_stream_len = size;
    g_stream_pos = 0;

    (void)MqttClient_WaitMessage(&g_client, 100);

    /* ============================================================
     * EXPLORE (H2): v5 CONNACK during the connect handshake.
     * MqttClient_Connect issues a CONNECT then waits for a
     * CONNECT_ACK; with protocol_level 5 the CONNACK tail is run
     * through MqttDecode_ConnectAck -> MqttDecode_Props ->
     * MqttDecode_Vbi with the same unchecked property-body
     * arithmetic.
     *
     * We splice: force the incoming stream's first packet to be a
     * CONNACK (type 0x20) while letting the fuzzer own everything
     * after the type byte (remaining-length VBI, ack flags, reason
     * code, props-len VBI, property bodies).
     * ============================================================ */
    {
        /* Build a CONNACK-shaped stream: 0x20 then the fuzzed tail. */
        static byte connack_stream[RX_BUF_SZ];
        size_t tail = size;
        if (tail > sizeof(connack_stream) - 1) tail = sizeof(connack_stream) - 1;
        connack_stream[0] = (byte)MQTT_PACKET_TYPE_CONNECT_ACK << 4; /* 0x20 */
        /* Keep the fuzzer-owned remainder verbatim after the type byte,
         * so mutations of the PoC flow straight into the CONNACK fields. */
        memcpy(&connack_stream[1], data + 1, (tail > 0) ? (tail - 1) : 0);
        size_t cstream_len = (tail > 0) ? tail : 1;

        reset_client_state();
        g_stream = connack_stream;
        g_stream_len = cstream_len;
        g_stream_pos = 0;

        MqttConnect mc;
        memset(&mc, 0, sizeof(mc));
        mc.keep_alive_sec = 10;
        mc.clean_session = 1;
        mc.client_id = "fuzz";
#ifdef WOLFMQTT_V5
        mc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        (void)MqttClient_Connect(&g_client, &mc);
    }

    return 0;
}
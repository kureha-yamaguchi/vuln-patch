#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* ---- global fake-socket state: the fuzz input IS the network stream ---- */
static const uint8_t* g_in_data = nullptr;
static size_t         g_in_size = 0;
static size_t         g_in_pos  = 0;

static MqttClient g_client;
static MqttNet    g_net;

static uint8_t g_tx_buf[4096];
static uint8_t g_rx_buf[4096];

static bool g_init_done = false;

/* ---- network callbacks ---- */
static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;

    size_t remain = (g_in_pos < g_in_size) ? (g_in_size - g_in_pos) : 0;
    if (remain == 0) {
        /* No more bytes: signal error so the client stops waiting. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;

    memcpy(buf, g_in_data + g_in_pos, n);
    g_in_pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend all bytes were written. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- one-time library/client initialization ---- */
static bool Initialize(void)
{
    memset(&g_net, 0, sizeof(g_net));
    g_net.connect    = mqtt_connect_cb;
    g_net.read       = mqtt_recv_cb;
    g_net.write      = mqtt_write_cb;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context    = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net, NULL,
                             g_tx_buf, (int)sizeof(g_tx_buf),
                             g_rx_buf, (int)sizeof(g_rx_buf),
                             1000 /* timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    if (!g_init_done) {
        if (!Initialize())
            return 0;
        g_init_done = true;
    }

    /* Serve the fuzz bytes as the raw network stream. This preserves the
     * reference harness's byte->API mapping: the recorded PoC is exactly
     * the sequence of bytes the fake socket returns, consumed the same way
     * MqttPacket_Read consumes them. */
    g_in_data = data;
    g_in_size = size;
    g_in_pos  = 0;

    /* Reset per-iteration client message/packet state so each input starts
     * a fresh wait loop. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    memset(&g_client.packet, 0, sizeof(g_client.packet));

    /* Force MQTT v5 so the CONNACK / ACK property decoders run
     * (MqttDecode_Props is only called when protocol_level >= 5). */
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* H2 route: drive MqttClient_Connect. It encodes/writes a CONNECT
     * (swallowed by mqtt_write_cb) then calls MqttClient_WaitType waiting
     * for the CONNECT_ACK. The first packet pulled from our stream is
     * decoded as a CONNACK via MqttClient_DecodePacket -> MqttDecode_ConnectAck
     * -> MqttDecode_Props -> MqttDecode_Vbi (the crash region). */
    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session  = 1;
    connect.client_id      = "f";
#ifdef WOLFMQTT_V5
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    (void)MqttClient_Connect(&g_client, &connect);

    /* Release any properties the decoders attached to the ack/msg objects so
     * we don't leak across iterations. The library owns rx/tx buffers; do not
     * free those. */
#ifdef WOLFMQTT_V5
    if (connect.ack.props != NULL) {
        MqttProps_Free(connect.ack.props);
        connect.ack.props = NULL;
    }
#endif

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* ------------------------------------------------------------------ */
/* Global in-memory "network": the fuzz input is the RX byte stream.   */
/* ------------------------------------------------------------------ */
static const uint8_t* g_rx_data = nullptr;
static size_t         g_rx_size = 0;
static size_t         g_rx_pos  = 0;

static int mqtt_connect(void *context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t remaining = (g_rx_pos < g_rx_size) ? (g_rx_size - g_rx_pos) : 0;
    if (remaining == 0) {
        /* No more data: signal an error so decode runs on what we have */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remaining)
        n = remaining;

    memcpy(buf, g_rx_data + g_rx_pos, n);
    g_rx_pos += n;
    return (int)n;
}

static int mqtt_write(void *context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int mqtt_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ------------------------------------------------------------------ */
/* One-time library / client setup                                    */
/* ------------------------------------------------------------------ */
#define TX_BUF_SIZE 1024
#define RX_BUF_SIZE 1024

static bool       g_init_done = false;
static MqttClient g_client;
static MqttNet    g_net;
static byte       g_tx_buf[TX_BUF_SIZE];
static byte       g_rx_buf[RX_BUF_SIZE];

static bool Initialize(void)
{
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = mqtt_connect;
    g_net.read       = mqtt_recv;
    g_net.write      = mqtt_write;
    g_net.disconnect = mqtt_disconnect;
    g_net.context    = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net, nullptr,
                             g_tx_buf, TX_BUF_SIZE,
                             g_rx_buf, RX_BUF_SIZE,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    return true;
}

/* Reset the per-input decode state so each call starts at MQTT_MSG_BEGIN. */
static void ResetState(void)
{
    g_rx_pos = 0;

    /* Reset packet reader state machine. */
    memset(&g_client.packet, 0, sizeof(g_client.packet));
    g_client.read.pos = 0;
    g_client.read.len = 0;

    /* Reset the message-object state so WaitType restarts at BEGIN. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
}

/* ------------------------------------------------------------------ */
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (data == nullptr || size == 0)
        return 0;

    if (!g_init_done) {
        if (!Initialize())
            return 0;
        g_init_done = true;
    }

    /* The whole fuzz buffer is the RX byte stream, exactly as the
     * reference harness feeds it to MqttClient_WaitMessage via recv. */
    g_rx_data = data;
    g_rx_size = size;

    /* ---- ANCHOR: reproduce the reference harness mapping ----
     * Feed (data,size) as the network stream and let the generic
     * WaitMessage path parse it. This is the recorded-PoC route
     * (type/remaining-len VBI -> DecodePacket -> packet decode -> Props -> Vbi).
     */
    ResetState();
    {
        int rc = MqttClient_WaitMessage(&g_client, 0 /* timeout */);
        (void)rc;
    #ifdef WOLFMQTT_V5
        /* free any props the decode may have allocated into client->msg */
        if (g_client.msg.disconnect.props != nullptr) {
            MqttProps_Free(g_client.msg.disconnect.props);
            g_client.msg.disconnect.props = nullptr;
        }
    #endif
    }

    /* ---- EXPLORE (H5): drive the SAME bytes through the AUTH route ----
     * MqttClient_Auth -> MqttClient_WaitType(MQTT_PACKET_TYPE_AUTH)
     * -> MqttClient_DecodePacket -> MqttDecode_Auth -> MqttDecode_Vbi/Props.
     * This opens a route (MqttClient_Auth / MqttDecode_Auth) that no
     * accepted harness exercises, letting the fuzzer discover the same
     * wrapped-buf_len class of bug on the AUTH in-function branch.
     */
    ResetState();
    {
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));

        int rc = MqttClient_Auth(&g_client, &auth);
        (void)rc;
    #ifdef WOLFMQTT_V5
        if (auth.props != nullptr) {
            MqttProps_Free(auth.props);
            auth.props = nullptr;
        }
    #endif
    }

    return 0;
}
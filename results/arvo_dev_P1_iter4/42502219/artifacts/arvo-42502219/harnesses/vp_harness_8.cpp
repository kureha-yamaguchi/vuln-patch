#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* ---- in-memory network stream fed to the client's recv callback ---- */
static const uint8_t* g_stream = nullptr;
static size_t         g_stream_len = 0;
static size_t         g_stream_pos = 0;

static int mqtt_connect_cb(void *context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t remaining = (g_stream_pos < g_stream_len)
                     ? (g_stream_len - g_stream_pos) : 0;
    if (remaining == 0) {
        /* no more bytes to deliver */
        return MQTT_CODE_ERROR_TIMEOUT;
    }

    int n = buf_len;
    if ((size_t)n > remaining)
        n = (int)remaining;

    memcpy(buf, g_stream + g_stream_pos, (size_t)n);
    g_stream_pos += (size_t)n;
    return n;
}

static int mqtt_write_cb(void *context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}

static int mqtt_disconnect_cb(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- library state, initialised once ---- */
static bool      g_init = false;
static MqttClient g_client;
static MqttNet    g_net;
static uint8_t*   g_tx_buf = nullptr;
static uint8_t*   g_rx_buf = nullptr;
static const int  TX_SIZE = 1024;
static const int  RX_SIZE = 1024;

static bool initialize(void)
{
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_tx_buf = (uint8_t*)malloc(TX_SIZE);
    g_rx_buf = (uint8_t*)malloc(RX_SIZE);
    if (g_tx_buf == nullptr || g_rx_buf == nullptr)
        return false;

    g_net.connect    = mqtt_connect_cb;
    g_net.read       = mqtt_recv_cb;
    g_net.write      = mqtt_write_cb;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context    = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net, NULL,
                             g_tx_buf, TX_SIZE,
                             g_rx_buf, RX_SIZE,
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!g_init) {
        if (!initialize())
            return 0;
        g_init = true;
    }

    if (size == 0)
        return 0;

    /* Reset per-input network stream state. The whole fuzz buffer IS the
     * byte stream the recv callback hands back, consumed sequentially.
     * This preserves the reference harness's byte->API mapping: the PoC
     * bytes flow unmodified into MqttPacket_Read -> MqttClient_DecodePacket. */
    g_stream     = data;
    g_stream_len = size;
    g_stream_pos = 0;

    /* Reset client read/write packet accounting so each input starts fresh.
     * We must NOT re-init the whole client (that would re-register state the
     * library owns); only reset the transient per-packet / per-message
     * bookkeeping that controls the decode path. */
    g_client.packet.buf_len = 0;
    g_client.packet.stat    = MQTT_PK_BEGIN;
    g_client.read.pos       = 0;
    g_client.read.len       = 0;
    g_client.write.pos      = 0;
    g_client.write.len      = 0;
    g_client.msg.disconnect.stat = MQTT_MSG_BEGIN;

    /* H2: make props be decoded in v5 CONNACK / ACKs. protocol_level==5
     * selects the property-decoding branches in MqttClient_DecodePacket. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* ---- ANCHOR: feed the whole stream through the generic wait path ----
     * MqttClient_WaitMessage -> WaitMessage_ex -> WaitType ->
     * MqttPacket_Read (recv_cb) -> MqttClient_DecodePacket -> the per-type
     * decoders (Disconnect/ConnectAck/Publish/Acks) -> MqttDecode_Props ->
     * MqttDecode_Vbi. The first PoC byte selects the packet type; the rest
     * is the variable header + properties. */
    (void)MqttClient_WaitMessage(&g_client, 100);

    /* ---- EXPLORE H2: drive the connect handshake, which specifically waits
     * for a v5 CONNACK and decodes its property tail via MqttDecode_Props.
     * We rewind the stream so the same bytes are re-parsed as a CONNACK tail
     * against the connect-ack object. Connect() will encode+write a CONNECT
     * (swallowed by write_cb) then WaitType(CONNECT_ACK), reading our bytes. */
    g_stream_pos = 0;
    g_client.packet.buf_len = 0;
    g_client.packet.stat    = MQTT_PK_BEGIN;
    g_client.read.pos       = 0;
    g_client.read.len       = 0;
    g_client.write.pos      = 0;
    g_client.write.len      = 0;

    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    connect.stat          = MQTT_MSG_BEGIN;
    connect.keep_alive_sec = 60;
    connect.clean_session  = 1;
    connect.client_id      = "f";
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    (void)MqttClient_Connect(&g_client, &connect);

    /* Free any property lists the decoders may have allocated and attached
     * to the stack objects / client message, to avoid leaks across inputs.
     * The library hangs decoded props off the packet objects; connect.ack
     * props and the generic msg props get freed here. */
    if (connect.ack.props != NULL) {
        MqttProps_Free(connect.ack.props);
        connect.ack.props = NULL;
    }

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Feed state: the fuzz bytes are served to the recv callback ---- */
struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FeedState g_feed;

static int fuzz_connect(void* context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = (g_feed.pos < g_feed.size) ? (g_feed.size - g_feed.pos) : 0;
    if (remain == 0) {
        /* No more bytes: emulate a closed/errored connection so the
         * client stops waiting rather than spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- One-time library init ---- */
static int g_inited = 0;
static MqttClient g_client;
static MqttNet g_net;

#define RX_BUF_SZ 1024
#define TX_BUF_SZ 1024
static byte g_rx_buf[RX_BUF_SZ];
static byte g_tx_buf[TX_BUF_SZ];

static int message_cb(MqttClient* client, MqttMessage* message,
    byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

static void ensure_init(void)
{
    if (g_inited) return;
    g_inited = 1;

    memset(&g_net, 0, sizeof(g_net));
    g_net.connect = fuzz_connect;
    g_net.read = fuzz_recv;
    g_net.write = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context = NULL;

    memset(&g_client, 0, sizeof(g_client));
    MqttClient_Init(&g_client, &g_net, message_cb,
        g_tx_buf, TX_BUF_SZ, g_rx_buf, RX_BUF_SZ, 1000);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) return 0;

    ensure_init();

    /* Reset the per-input feed buffer: the whole fuzz stream is handed
     * to the recv callback exactly as the reference harness does (no
     * re-encoding, no length prefix). The library parses these bytes as
     * the network responses to a CONNECT handshake. */
    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos  = 0;

    /* Reset per-input client state so we always start a clean handshake. */
    g_client.packet.stat = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.read.pos = 0;
    g_client.read.total = 0;
    g_client.write.pos = 0;
    g_client.write.total = 0;
    g_client.msg.connect.stat = MQTT_MSG_BEGIN;

    /* v5: this is the controlling precondition for H2 — only when
     * protocol_level >= 5 does MqttDecode_ConnectAck call MqttDecode_Props
     * on the CONNACK tail, which is where the unchecked property-body
     * arithmetic lives. Give the fuzzer the whole range via a carved byte. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Build a CONNECT request structure. We don't care about its contents
     * for reaching the CONNACK decode path — MqttClient_Connect writes the
     * CONNECT (swallowed by fuzz_write) then waits for a CONNACK, which it
     * reads from our fuzz stream via fuzz_recv. That read drives
     * MqttClient_WaitType -> MqttClient_DecodePacket ->
     * MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi. */
    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "f";
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Drive the handshake: the response bytes (the CONNACK packet shaped by
     * the fuzzer: fixed header 0x20, remain-len VBI, ack flags, reason code,
     * props-len VBI, property bodies) flow in through fuzz_recv. The
     * oversized BINARY/STRING/STRING_PAIR property lengths cause buf to run
     * past rx_buf and MqttDecode_Vbi to read out of bounds. */
    (void)MqttClient_Connect(&g_client, &connect);

    /* Also exercise the generic wait path with the remaining bytes, in case
     * the handshake consumed only part of the stream — this gives a second
     * decode entry (MqttClient_WaitMessage -> WaitType -> DecodePacket) over
     * whatever bytes remain, keeping protocol_level=5 so v5 props decode. */
    g_client.msg.connect.stat = MQTT_MSG_BEGIN;
    (void)MqttClient_WaitMessage(&g_client, 1000);

    return 0;
}
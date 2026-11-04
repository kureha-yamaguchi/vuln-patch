#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* State for feeding fuzz bytes to the MQTT client's recv callback. */
struct FuzzFeed {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzFeed g_feed;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == NULL || buf_len <= 0)
        return MQTT_CODE_ERROR_BAD_ARG;

    size_t remaining = (g_feed.pos < g_feed.size)
                           ? (g_feed.size - g_feed.pos) : 0;
    if (remaining == 0) {
        /* Nothing left to feed: signal error so the client stops. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    int n = buf_len;
    if ((size_t)n > remaining)
        n = (int)remaining;

    memcpy(buf, g_feed.data + g_feed.pos, (size_t)n);
    g_feed.pos += (size_t)n;
    return n;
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

/* Called for any incoming publish message. */
static int fuzz_message_cb(MqttClient* client, MqttMessage* message,
                           byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

/* Persistent library objects, allocated once. */
#define FUZZ_BUF_SIZE 4096

static bool g_init = false;
static MqttClient g_client;
static MqttNet g_net;
static byte* g_tx_buf = nullptr;
static byte* g_rx_buf = nullptr;

static bool EnsureInit(void)
{
    if (g_init)
        return true;

    g_tx_buf = (byte*)malloc(FUZZ_BUF_SIZE);
    g_rx_buf = (byte*)malloc(FUZZ_BUF_SIZE);
    if (g_tx_buf == nullptr || g_rx_buf == nullptr)
        return false;

    memset(&g_net, 0, sizeof(g_net));
    g_net.connect = fuzz_connect;
    g_net.read = fuzz_recv;
    g_net.write = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context = &g_feed;

    memset(&g_client, 0, sizeof(g_client));

    int rc = MqttClient_Init(&g_client, &g_net, fuzz_message_cb,
                             g_tx_buf, FUZZ_BUF_SIZE,
                             g_rx_buf, FUZZ_BUF_SIZE,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

    g_init = true;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0)
        return 0;

    try {
        if (!EnsureInit())
            return 0;

        /* Reset the recv feed to the raw fuzz bytes — fed verbatim to the
         * MQTT client's receive path, exactly as the reference harness does
         * (no prefix consumed, no re-encoding). The PoC bytes are the raw
         * socket stream. */
        g_feed.data = data;
        g_feed.size = size;
        g_feed.pos = 0;

        /* Reset per-message/packet parse state so each input starts clean.
         * These fields exist in the MqttClient/MqttObject structs of this
         * checkout. */
        memset(&g_client.msg, 0, sizeof(g_client.msg));
        g_client.packet.buf_len = 0;
        g_client.packet.header_len = 0;
        g_client.read.pos = 0;
        g_client.read.len = 0;

        /* Advertise MQTT v5 so property sections are parsed (CONNACK,
         * DISCONNECT, PUBLISH, etc. all go through MqttDecode_Props ->
         * MqttDecode_Vbi). This opens the H2 CONNACK route and keeps the
         * DISCONNECT anchor working. */
#ifdef WOLFMQTT_V5
        g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        /* Drive the wait/decode path. This reaches:
         *   MqttClient_WaitMessage -> MqttClient_WaitMessage_ex
         *     -> MqttClient_WaitType -> MqttClient_DecodePacket
         *     -> MqttDecode_{ConnectAck,Disconnect,Publish,...}
         *     -> MqttDecode_Props -> MqttDecode_Vbi
         * The packet type is taken from the first fuzz byte, so mutations
         * reach CONNACK (0x20), PUBLISH, DISCONNECT and the other v5
         * property-bearing packets. */
        (void)MqttClient_WaitMessage(&g_client, 50 /* timeout_ms */);

    } catch (...) {
        return 0;
    }

    return 0;
}
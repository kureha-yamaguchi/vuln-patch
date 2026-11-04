#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Per-input feed state for the recv callback. */
struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FeedState g_feed;

/* Network callbacks. recv hands the fuzzer bytes straight to MqttPacket_Read,
 * which is exactly how the socket layer would deliver an attacker's packet. */
static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remain = (g_feed.pos < g_feed.size) ? (g_feed.size - g_feed.pos) : 0;
    if (remain == 0) {
        /* No more data: signal error so the client stops waiting. */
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
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

#define FUZZ_BUF_SZ 4096

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    MqttClient client;
    MqttNet net;
    static byte tx_buf[FUZZ_BUF_SZ];
    static byte rx_buf[FUZZ_BUF_SZ];

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = nullptr;

    try {
        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx_buf, FUZZ_BUF_SZ,
                                 rx_buf, FUZZ_BUF_SZ,
                                 1000);
        if (rc != MQTT_CODE_SUCCESS)
            return 0;
    } catch (...) {
        return 0;
    }

    /* Drive the MQTT v5 property-parsing paths. The protocol_level is read by
     * MqttClient_DecodePacket when dispatching to the per-type decoders
     * (ConnectAck/Publish/Disconnect/...), selecting the v5 property block. */
#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos  = 0;

    /* Reset message/packet state so WaitMessage starts clean. */
    memset(&client.msg, 0, sizeof(client.msg));

    try {
        /* Most direct route into MqttClient_DecodePacket: the fuzz bytes
         * become the raw rx packet. The fixed-header type byte (data[0])
         * selects the per-type decoder; 0x20 -> CONNACK (H2), 0x40 ->
         * DISCONNECT (original PoC), etc. Each dispatches through
         * MqttDecode_Props -> MqttDecode_Vbi. */
        (void)MqttClient_WaitMessage(&client, 1000);
    } catch (...) {
        return 0;
    }

    return 0;
}
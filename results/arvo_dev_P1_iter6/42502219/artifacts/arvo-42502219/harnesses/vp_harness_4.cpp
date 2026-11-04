#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* State shared with the fake network read callback */
namespace {
    const uint8_t* g_data = nullptr;
    size_t g_size = 0;
    size_t g_pos = 0;

    static int fuzz_connect(void* context, const char* host, word16 port,
                            int timeout_ms)
    {
        (void)context; (void)host; (void)port; (void)timeout_ms;
        return MQTT_CODE_SUCCESS;
    }

    /* Feed fuzz bytes to the library as if read from the socket. */
    static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
    {
        (void)context; (void)timeout_ms;
        if (buf == nullptr || buf_len <= 0)
            return MQTT_CODE_ERROR_BAD_ARG;
        if (g_pos >= g_size)
            return MQTT_CODE_ERROR_TIMEOUT;
        int n = buf_len;
        size_t avail = g_size - g_pos;
        if ((size_t)n > avail)
            n = (int)avail;
        memcpy(buf, g_data + g_pos, (size_t)n);
        g_pos += (size_t)n;
        return n;
    }

    static int fuzz_write(void* context, const byte* buf, int buf_len,
                          int timeout_ms)
    {
        (void)context; (void)buf; (void)timeout_ms;
        /* pretend the whole write succeeded */
        return buf_len;
    }

    static int fuzz_disconnect(void* context)
    {
        (void)context;
        return MQTT_CODE_SUCCESS;
    }
}

#define FUZZ_BUF_SZ 1024

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    /*
     * Build a CONNACK (0x20) container around the fuzz bytes and feed it
     * through MqttClient_Connect -> MqttClient_WaitType -> DecodePacket ->
     * MqttDecode_ConnectAck -> MqttDecode_Props. The fuzzer owns the
     * remaining-length VBI, ack flags, reason code, property-length VBI,
     * and property bytes.
     *
     * We splice: byte[0] = CONNACK fixed header (0x20) forced.
     * The rest (remaining-length VBI, variable header, properties) comes
     * straight from the fuzz input so libFuzzer controls every length field
     * (the whole range, unclamped).
     */

    /* Construct the wire packet into a heap buffer. */
    size_t pkt_cap = size + 4;
    uint8_t* pkt = (uint8_t*)malloc(pkt_cap);
    if (pkt == nullptr)
        return 0;

    size_t pkt_len = 0;
    /* Force CONNACK packet type in the fixed-header type/flags byte. */
    pkt[pkt_len++] = MQTT_PACKET_TYPE_CONNECT_ACK << 4; /* 0x20 */

    /*
     * Everything after the first byte of the fuzz input becomes the rest of
     * the packet verbatim: this is the remaining-length VBI followed by the
     * CONNACK variable header (ack flags, reason code, property-length VBI,
     * property payload). We do NOT re-encode or clamp any of these so the
     * fuzzer can drive the property-length and per-property lengths past the
     * received-buffer boundary, exactly the condition H3 is about.
     *
     * We take fuzz byte[0] as an extra entropy byte folded into remaining
     * length shaping via the raw stream; to keep the PoC mapping faithful we
     * just append data[1..] after our forced header. Many mutations will put
     * a valid VBI here; those that don't are rejected cleanly by the decoder.
     */
    size_t rest = size - 1;
    memcpy(pkt + pkt_len, data + 1, rest);
    pkt_len += rest;

    /* Expose the constructed packet to the recv callback. */
    g_data = pkt;
    g_size = pkt_len;
    g_pos = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &client;

    static uint8_t* tx_buf = nullptr;
    static uint8_t* rx_buf = nullptr;
    if (tx_buf == nullptr) tx_buf = (uint8_t*)malloc(FUZZ_BUF_SZ);
    if (rx_buf == nullptr) rx_buf = (uint8_t*)malloc(FUZZ_BUF_SZ);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(pkt);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, FUZZ_BUF_SZ,
                             rx_buf, FUZZ_BUF_SZ,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(pkt);
        return 0;
    }

    /* Force the v5 property decode path. */
#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Build a minimal MqttConnect so MqttClient_Connect has something to
     * encode and then wait for a CONNACK (which our recv callback supplies
     * from the fuzz bytes). */
    MqttConnect mc;
    memset(&mc, 0, sizeof(mc));
    mc.keep_alive_sec = 60;
    mc.clean_session = 1;
    mc.client_id = "f";
#ifdef WOLFMQTT_V5
    mc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /*
     * MqttClient_Connect encodes the CONNECT, writes it (our write callback
     * swallows it), then waits for the CONNACK via MqttClient_WaitType, which
     * reads our spliced packet through MqttPacket_Read and decodes it through
     * MqttClient_DecodePacket -> MqttDecode_ConnectAck -> MqttDecode_Props.
     * This is the new route (H3) distinct from the DISCONNECT PoC path.
     */
    rc = MqttClient_Connect(&client, &mc);
    (void)rc;

    /* Free any properties the decoder may have allocated onto the ack. */
#ifdef WOLFMQTT_V5
    if (mc.ack.props != NULL) {
        MqttProps_Free(mc.ack.props);
        mc.ack.props = NULL;
    }
#endif

    free(pkt);
    g_data = nullptr;
    g_size = 0;
    g_pos = 0;

    return 0;
}
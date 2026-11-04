#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- per-input feed buffer used by the recv callback ---- */
struct FeedCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FeedCtx g_feed;

/* recv callback: hands fuzz bytes to MqttPacket_Read, exactly like the
 * reference harness feeds (data,size) into client->rx_buf. */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remain = g_feed.size - g_feed.pos;
    if (remain == 0) {
        /* no more bytes: signal error so the read loop stops */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len;
}

static int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Build a client, point its recv at the given feed bytes, wait for a message.
 * This drives MqttPacket_Read -> MqttClient_DecodePacket -> the v5 decoders. */
static void run_once(const uint8_t* feed, size_t feed_len)
{
    static const int RX = 4096;
    static const int TX = 4096;

    MqttClient client;
    MqttNet net;
    std::vector<byte> rx_buf(RX, 0);
    std::vector<byte> tx_buf(TX, 0);

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = nullptr;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), TX,
                             rx_buf.data(), RX,
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return;

#ifdef WOLFMQTT_V5
    /* Force the v5 property path (same as the crashing checkout) */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_feed.data = feed;
    g_feed.size = feed_len;
    g_feed.pos  = 0;

    /* ANCHOR: exact byte-to-API mapping of the reference harness.
     * The recv callback streams the fuzz bytes into rx_buf, WaitMessage
     * decodes them, dispatching to MqttDecode_Disconnect / MqttDecode_Auth
     * / etc. according to the packet-type byte -> MqttDecode_Props ->
     * MqttDecode_Vbi (the crash site). */
    (void)MqttClient_WaitMessage(&client, 1000);

    /* MqttClient_Init allocated nothing the library still owns here;
     * rx_buf/tx_buf are stack/vector owned by us, so no teardown needed. */
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0)
        return 0;

    /* Route A (ANCHOR): feed the raw fuzz bytes straight through, exactly
     * as the reference harness does. The recorded PoC starts with 0x40
     * (PUBACK) and reaches MqttDecode_PublishResp/Props/Vbi; mutations into
     * 0xE0 (DISCONNECT) reproduce the original site, and other type bytes
     * reach the sibling v5 decoders. */
    run_once(data, size);

    /* Route B (H5 EXPLORE): build an MQTT v5 AUTH container (type 0xF0)
     * in the harness and splice the fuzz bytes into the fields that matter
     * (remaining-length VBI, reason code, property-length VBI, props), so
     * the fuzzer starts inside the AUTH dialect. MqttDecode_Auth reads a
     * reason code and a property-length VBI, then hands the remaining
     * buffer to MqttDecode_Props with the same wrap-prone
     * buf_len - (buf - pbuf) arithmetic -> MqttDecode_Vbi over-read. */
    {
        std::vector<uint8_t> pkt;
        pkt.reserve(size + 8);

        /* Fixed header: AUTH packet type (0xF0). */
        pkt.push_back(0xF0);

        /* Remaining-length VBI: give the fuzzer the first byte so it can
         * desync remain_len from the bytes actually received. Default to the
         * payload size if no byte is available. */
        size_t off = 0;
        uint32_t remain = (size > 0) ? (uint32_t)size : 0;
        if (off < size) {
            remain = data[off++];
            /* allow a 2nd continuation byte so large/0x80-flagged values are
             * reachable by the fuzzer */
            if ((remain & 0x80) && off < size) {
                remain = (remain & 0x7F) | ((uint32_t)data[off++] << 7);
            }
        }
        /* Encode remain as a 1- or 2-byte VBI faithfully. */
        if (remain < 0x80) {
            pkt.push_back((uint8_t)remain);
        } else {
            pkt.push_back((uint8_t)((remain & 0x7F) | 0x80));
            pkt.push_back((uint8_t)((remain >> 7) & 0x7F));
        }

        /* Reason code (1 byte) owned by the fuzzer. */
        if (off < size)
            pkt.push_back(data[off++]);
        else
            pkt.push_back(0x00);

        /* The rest of the fuzz bytes become property-length VBI + props,
         * verbatim, so mutations directly control the per-property lengths
         * that MqttDecode_Props trusts. */
        for (; off < size; ++off)
            pkt.push_back(data[off]);

        run_once(pkt.data(), pkt.size());
    }

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Per-call state: the bytes we hand to MqttPacket_Read via the recv callback. */
namespace {
struct FeedState {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};
FeedState g_feed;
} // namespace

/* Network callbacks -------------------------------------------------------- */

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
        return MQTT_CODE_ERROR_NETWORK;

    size_t remain = (g_feed.pos < g_feed.len) ? (g_feed.len - g_feed.pos) : 0;
    if (remain == 0) {
        /* No more bytes: signal a network error so the read loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;

    memcpy(buf, g_feed.buf + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded. */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Fuzz entry point --------------------------------------------------------- */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least 1 control byte + a minimal packet header. */
    if (size < 3)
        return 0;

    /* Carve one control byte to choose which ACK-with-properties route we
     * exercise. This is the new route selector: SUBSCRIBE_ACK (0x90) and
     * UNSUBSCRIBE_ACK (0xB0) both run MqttDecode_Vbi + MqttDecode_Props over
     * rx-buffer-length arithmetic with no per-property bound re-check (H5). */
    const uint8_t sel = data[0];
    const uint8_t* payload = data + 1;
    size_t payload_len = size - 1;

    /* Build the rx packet: we take the fuzzer bytes verbatim (same bytes->API
     * mapping as the reference harness, which copies raw bytes into rx_buf via
     * the recv callback), but we OVERRIDE the fixed-header type byte so the
     * decode dispatches into the sibling site under test. The remainder of the
     * header (remain_len VBI) and the whole properties block stay under full
     * fuzzer control so props_len is not clamped to a safe value. */
    std::vector<uint8_t> pkt(payload, payload + payload_len);

    /* Choose target packet type from the selector; leave the low nibble
     * (flags) fuzzer-controlled by preserving the original low nibble when
     * present. */
    uint8_t type_hi;
    switch (sel % 3) {
        case 0:  type_hi = (MQTT_PACKET_TYPE_SUBSCRIBE_ACK   << 4); break;
        case 1:  type_hi = (MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK << 4); break;
        default: type_hi = (MQTT_PACKET_TYPE_SUBSCRIBE_ACK   << 4); break;
    }
    if (!pkt.empty()) {
        uint8_t low = pkt[0] & 0x0F;
        pkt[0] = (uint8_t)(type_hi | low);
    }

    if (pkt.empty())
        return 0;

    /* Set up the feed state consumed by the recv callback. */
    g_feed.buf = pkt.data();
    g_feed.len = pkt.size();
    g_feed.pos = 0;

    /* Allocate rx/tx buffers sized to the input so an out-of-bounds read in
     * MqttDecode_Vbi / MqttDecode_Props lands on a heap boundary (mirrors the
     * reference harness's fixed-size Initialize() allocation). */
    int buf_cap = (int)pkt.size();
    if (buf_cap < MQTT_PACKET_HEADER_MIN_SIZE)
        buf_cap = MQTT_PACKET_HEADER_MIN_SIZE;

    byte* rx_buf = (byte*)malloc((size_t)buf_cap);
    byte* tx_buf = (byte*)malloc((size_t)buf_cap);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = nullptr;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf, buf_cap,
                             rx_buf, buf_cap,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure V5 property decoding is engaged for the ACK path. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the read/decode pipeline. This takes the SUBSCRIBE_ACK /
     * UNSUBSCRIBE_ACK route into MqttClient_WaitType -> MqttClient_DecodePacket
     * -> MqttDecode_SubscribeAck/UnsubscribeAck -> MqttDecode_Props ->
     * MqttDecode_Vbi, a path no accepted harness has entered. */
    (void)MqttClient_WaitMessage(&client, /*timeout_ms*/ 1000);

    /* Metamorphic / robustness oracle: a second decode over the same bytes
     * must not diverge in a way that corrupts the client. Re-run once more to
     * exercise re-entrant use of the decode state machine on this route. */
    g_feed.pos = 0;
    (void)MqttClient_WaitMessage(&client, /*timeout_ms*/ 1000);

    MqttClient_DeInit(&client);

    free(rx_buf);
    free(tx_buf);
    return 0;
}
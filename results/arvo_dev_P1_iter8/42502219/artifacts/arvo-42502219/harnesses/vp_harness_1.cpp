#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H2: MqttDecode_ConnectAck sibling of the DISCONNECT property overflow.
 *
 * We drive MqttClient_WaitMessage with a CONNACK packet (type 0x20) so that
 * MqttClient_DecodePacket dispatches to MqttDecode_ConnectAck, which decodes
 * a v5 property block via MqttDecode_Props -> MqttDecode_Vbi. The fuzzer owns
 * the remaining-length, connack flags/reason byte, props_len VBI and the
 * property identifier/data bytes, i.e. the exact fields whose unchecked
 * lengths produce the heap-buffer-overflow in MqttDecode_Vbi.
 *
 * The harness builds the CONNACK container (fixed magic 0x20) and splices the
 * fuzz bytes verbatim into the variable-header/property region, so the fuzzer
 * starts inside the right dialect. The remainder of the fuzz input is fed to
 * the library as the packet payload exactly as the reference harness feeds
 * raw bytes (no re-encoding, no length prefix).
 */

/* The recv callback hands bytes from this input buffer to the client. */
namespace {
struct FeedState {
    const uint8_t* buf;
    size_t len;
    size_t off;
};
FeedState g_feed;
}

static int fuzz_connect(void *context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t avail = g_feed.len - g_feed.off;
    if (avail == 0) {
        /* No more data: signal error so the client stops waiting. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.buf + g_feed.off, n);
    g_feed.off += n;
    return (int)n;
}

static int fuzz_write(void *context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int fuzz_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Message callback - do nothing, library owns the memory. */
static int fuzz_msg_cb(MqttClient *client, MqttMessage *message,
                       byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least a couple of bytes to be worth anything. */
    if (size < 2)
        return 0;

    /*
     * Build a CONNACK container.
     *
     * Fixed header byte: 0x20 (CONNECT_ACK, flags 0).
     * Remaining length VBI.
     * Then the variable header: connack flags byte, reason code byte,
     * props_len VBI, property bytes.
     *
     * We let the fuzzer own the entire body after the fixed-header type byte
     * so that the remaining-length, flags, reason, props_len and property
     * identifiers are all attacker-controlled. We prepend only the 0x20 magic
     * so the dispatcher takes the CONNACK branch.
     *
     * To keep the remaining-length field sane-ish while still fuzzable, we
     * take the first fuzz byte as the raw remaining-length byte (single-byte
     * VBI) and splice the rest as the variable header / property payload.
     * This hands MqttDecode_ConnectAck a remain_len derived from fuzz bytes
     * and a property region derived from fuzz bytes.
     */

    std::vector<uint8_t> pkt;
    pkt.reserve(size + 4);

    /* Fixed header type: CONNACK. */
    pkt.push_back(0x20);

    /*
     * Remaining length: use the first fuzz byte directly as the (single-byte)
     * remaining length. libFuzzer owns it fully (0..255 with the single-byte
     * form; high bit set would make it a continuation which exercises the VBI
     * path too, but MqttDecode_FixedHeader will consume it accordingly).
     */
    const uint8_t remain_byte = data[0];
    pkt.push_back(remain_byte);

    /* The rest of the fuzz input becomes the CONNACK body, verbatim. */
    for (size_t i = 1; i < size; i++)
        pkt.push_back(data[i]);

    /* One-time library / client initialisation. */
    static MqttClient client;
    static MqttNet net;
    static std::vector<uint8_t> tx_buf;
    static std::vector<uint8_t> rx_buf;
    static bool inited = false;

    if (!inited) {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        net.connect = fuzz_connect;
        net.read = fuzz_recv;
        net.write = fuzz_write;
        net.disconnect = fuzz_disconnect;
        net.context = &client;

        tx_buf.resize(2048);
        rx_buf.resize(2048);

        int rc = MqttClient_Init(&client, &net, fuzz_msg_cb,
                                 tx_buf.data(), (int)tx_buf.size(),
                                 rx_buf.data(), (int)rx_buf.size(),
                                 1000 /*cmd_timeout_ms*/);
        if (rc != MQTT_CODE_SUCCESS)
            return 0;

        inited = true;
    }

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property-decoding path is taken. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Reset per-input message state so WaitType starts at BEGIN. */
    memset(&client.msg, 0, sizeof(client.msg));
    client.packet.stat = (MqttPacketStat)0;
    client.packet.buf_len = 0;
    client.read.pos = 0;
    client.read.total = 0;

    /* Point the feed state at the crafted packet. */
    g_feed.buf = pkt.data();
    g_feed.len = pkt.size();
    g_feed.off = 0;

    try {
        /*
         * Drives MqttClient_WaitMessage -> WaitMessage_ex -> WaitType ->
         * MqttPacket_Read (pulls our bytes) -> DecodePacket ->
         * MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi.
         */
        (void)MqttClient_WaitMessage(&client, 100 /*timeout_ms*/);
    } catch (...) {
        return 0;
    }

    return 0;
}
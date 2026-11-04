#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/*
 * H3: MqttDecode_ConnectAck
 *
 * Route: MqttClient_Init -> MqttClient_Connect (protocol_level 5)
 *        -> MqttClient_WaitType -> MqttClient_DecodePacket
 *        -> MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi
 *
 * The fake read callback supplies a CONNACK (0x20) packet built from the
 * fuzz bytes. The property-length VBI and property content are owned by the
 * fuzzer so that MqttDecode_Props' unchecked per-property length arithmetic
 * can push buf past the end of rx_buf and make MqttDecode_Vbi over-read.
 *
 * This opens a NEW route not covered by the DISCONNECT anchor harness:
 * it drives MqttClient_Connect, MqttDecode_ConnectAck and MqttPacket_Read.
 */

namespace {

struct FeedCtx {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FeedCtx g_feed;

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
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t remaining = (g_feed.off <= g_feed.size) ?
        (g_feed.size - g_feed.off) : 0;
    if (remaining == 0) {
        /* Nothing left to feed: signal network error so the client aborts
         * the wait loop instead of spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    int n = buf_len;
    if ((size_t)n > remaining)
        n = (int)remaining;

    memcpy(buf, g_feed.data + g_feed.off, (size_t)n);
    g_feed.off += (size_t)n;
    return n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the whole buffer was written; we discard it. */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Message callback (required by MqttClient_Init) --------------------------- */

static int fuzz_msg_cb(MqttClient* client, MqttMessage* message,
                       byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

/* VBI encoder (bounded, matches wire format) ------------------------------- */

static size_t encode_vbi(uint8_t* out, word32 x)
{
    size_t i = 0;
    do {
        uint8_t b = x & 0x7F;
        x >>= 7;
        if (x > 0)
            b |= 0x80;
        out[i++] = b;
    } while (x > 0 && i < 4);
    return i;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least: 1 ack-flags byte + 1 reason byte + some property bytes. */
    if (size < 3)
        return 0;

    /* ----------------------------------------------------------------------
     * Build a CONNACK (0x20) packet container around fuzzer-owned fields.
     *
     * Layout emitted into rx stream:
     *   [0x20]                       fixed header type
     *   [remaining-length VBI]       sized to cover the variable header below
     *   [ack flags]                  1 byte (fuzzed)
     *   [reason code]                1 byte (fuzzed)
     *   [property-length VBI]        fuzzer controlled (explicitly, NOT clamped)
     *   [property bytes]             fuzzer controlled
     *
     * We splice fuzz bytes into: ack flags, reason code, prop-len value, and
     * the property payload. The prop-len VBI value is carved directly from the
     * fuzz bytes and given the full range so MqttDecode_Props can be driven
     * past the end of the buffer.
     * ------------------------------------------------------------------------ */

    /* Carve controlling fields from the head of the input. */
    uint8_t ack_flags   = data[0];
    uint8_t reason_code = data[1];

    /* prop_len value: take from fuzz bytes, unclamped (full 32-bit range via
     * two bytes to keep it mutable yet reach large wrap-prone values). */
    word32 prop_len = (word32)data[2];
    if (size >= 4)
        prop_len |= ((word32)data[3]) << 8;
    if (size >= 5)
        prop_len |= ((word32)data[4]) << 16;

    /* Property payload = remainder of the input. */
    size_t pay_off = (size >= 5) ? 5 : (size >= 4 ? 4 : 3);
    const uint8_t* payload = data + pay_off;
    size_t payload_len = size - pay_off;

    /* Assemble the variable-header + payload portion. */
    static thread_local std::vector<uint8_t> vh;
    vh.clear();
    vh.push_back(ack_flags);
    vh.push_back(reason_code);

    uint8_t vbi[4];
    size_t vbi_n = encode_vbi(vbi, prop_len);
    for (size_t i = 0; i < vbi_n; i++)
        vh.push_back(vbi[i]);

    for (size_t i = 0; i < payload_len; i++)
        vh.push_back(payload[i]);

    /* remaining length = size of variable header portion. */
    word32 remain_len = (word32)vh.size();

    static thread_local std::vector<uint8_t> packet;
    packet.clear();
    packet.push_back(MQTT_PACKET_TYPE_CONNECT_ACK << 4); /* 0x20 */
    uint8_t rl_vbi[4];
    size_t rl_n = encode_vbi(rl_vbi, remain_len);
    for (size_t i = 0; i < rl_n; i++)
        packet.push_back(rl_vbi[i]);
    for (size_t i = 0; i < vh.size(); i++)
        packet.push_back(vh[i]);

    /* Wire the assembled packet into the recv feed. */
    g_feed.data = packet.data();
    g_feed.size = packet.size();
    g_feed.off  = 0;

    /* ----------------------------------------------------------------------
     * Set up a fresh client each run. Keep it cheap. We own all buffers.
     * ------------------------------------------------------------------------ */
    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = nullptr;

    const int RXTX = 2048;
    byte* tx_buf = (byte*)malloc(RXTX);
    byte* rx_buf = (byte*)malloc(RXTX);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, fuzz_msg_cb,
                             tx_buf, RXTX, rx_buf, RXTX,
                             5000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    /* Force MQTT v5 so the property path is taken in ConnectAck decoding. */
#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ----------------------------------------------------------------------
     * Drive the connect flow. MqttClient_Connect encodes a CONNECT, writes it
     * (discarded by fuzz_write), then waits for the CONNACK via WaitType ->
     * DecodePacket -> MqttDecode_ConnectAck -> MqttDecode_Props. Our feed
     * supplies the fuzzer-shaped CONNACK bytes.
     * ------------------------------------------------------------------------ */
    MqttConnect mc;
    memset(&mc, 0, sizeof(mc));
    mc.keep_alive_sec = 60;
    mc.clean_session  = 1;
    mc.client_id      = "f";
#ifdef WOLFMQTT_V5
    mc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    rc = MqttClient_Connect(&client, &mc);
    (void)rc;

    /* Clean up any properties the decode may have allocated into the ack. */
#ifdef WOLFMQTT_V5
    if (mc.ack.props != nullptr) {
        MqttProps_Free(mc.ack.props);
        mc.ack.props = nullptr;
    }
#endif

    free(tx_buf);
    free(rx_buf);
    return 0;
}
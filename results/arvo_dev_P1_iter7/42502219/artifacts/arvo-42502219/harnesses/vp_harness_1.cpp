#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H2: MqttDecode_ConnectAck sibling of the MqttDecode_Disconnect PoC.
 *
 * Route: MqttClient_Connect (protocol_level 5) -> MqttClient_WaitType ->
 *        MqttClient_DecodePacket (CONNECT_ACK) -> MqttDecode_ConnectAck ->
 *        MqttDecode_Props -> MqttDecode_Vbi.
 *
 * The connect-ack frame is delivered via the fuzz-backed net recv callback.
 * The fuzzer owns remain_len, ack flags, return code, the props-length VBI and
 * the property payload so it can drive an overlong property past rx_len.
 *
 * We build the v5 CONNACK container header in the harness (type nibble 0x20)
 * and splice the fuzz bytes into the body, so the library starts inside the
 * right dialect immediately.
 */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

/* Net recv: feed whatever remains of the fuzz-shaped frame buffer. */
static std::vector<uint8_t> g_frame;
static size_t g_frame_pos;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) {
        return 0;
    }
    if (g_frame_pos >= g_frame.size()) {
        /* no more data: behave like a closed/empty connection */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_frame.size() - g_frame_pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, &g_frame[g_frame_pos], n);
    g_frame_pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded; we never inspect outgoing bytes. */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least a handful of bytes to form a meaningful CONNACK body. */
    if (size < 2) {
        return 0;
    }

    g_state.data = data;
    g_state.size = size;
    g_state.pos = 0;

    /*
     * Build the CONNACK frame container:
     *   byte 0: fixed header type/flags = 0x20 (CONNECT_ACK)
     *   byte 1..: remaining-length VBI
     *   body...
     *
     * The caller's remaining-length can disagree with the actual bytes we
     * supply (that is a controlled field), and the body (ack flags, return
     * code, props VBI, property payload) all come straight from the fuzzer.
     *
     * To keep the PoC's bytes-to-API mapping (the first byte selects the
     * packet type), we let the fuzzer's first byte influence remaining-length
     * while forcing the type nibble so we always land in CONNECT_ACK.
     */

    /* carve a remaining-length value from the first byte (0..255) */
    size_t carve = 0;
    uint8_t rl_byte = data[carve++];
    const uint8_t* body = data + carve;
    size_t body_len = size - carve;

    g_frame.clear();
    g_frame.reserve(body_len + 4);

    /* fixed header type/flags: CONNECT_ACK */
    g_frame.push_back((uint8_t)(MQTT_PACKET_TYPE_CONNECT_ACK << 4));

    /*
     * Remaining-length VBI. We encode the fuzzer-chosen rl_byte directly.
     * If rl_byte has the continuation bit set we also push a second byte from
     * the body so the fuzzer can reach larger / wrapping remaining lengths
     * that disagree with the bytes actually delivered.
     */
    g_frame.push_back(rl_byte);
    if ((rl_byte & 0x80) && body_len > 0) {
        g_frame.push_back(body[0]);
    }

    /* splice the fuzz-controlled body (ack flags, return code, props, etc.) */
    for (size_t i = 0; i < body_len; i++) {
        g_frame.push_back(body[i]);
    }

    g_frame_pos = 0;

    /* ---- Initialize the client once-per-call (cheap, no temp files) ---- */
    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    static std::vector<byte> tx_buf;
    static std::vector<byte> rx_buf;
    const int buf_sz = 1024;
    if (tx_buf.size() != (size_t)buf_sz) tx_buf.assign(buf_sz, 0);
    if (rx_buf.size() != (size_t)buf_sz) rx_buf.assign(buf_sz, 0);

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &client;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), buf_sz,
                             rx_buf.data(), buf_sz,
                             1000 /*cmd_timeout_ms*/);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

    /* Force v5 so the ConnectAck/props path is taken. */
#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- Build a connect request and drive the connect handshake ---- */
    MqttConnect mc_connect;
    memset(&mc_connect, 0, sizeof(mc_connect));
    mc_connect.keep_alive_sec = 60;
    mc_connect.clean_session = 1;
    mc_connect.client_id = "fuzz";
#ifdef WOLFMQTT_V5
    mc_connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /*
     * MqttClient_Connect encodes & "writes" the CONNECT (swallowed by
     * fuzz_write), then calls MqttClient_WaitType waiting for CONNECT_ACK,
     * which reads our fuzz-shaped frame and runs MqttDecode_ConnectAck ->
     * MqttDecode_Props -> MqttDecode_Vbi.
     */
    (void)MqttClient_Connect(&client, &mc_connect);

    /*
     * Free any properties the decoder may have attached so repeated runs do
     * not leak; the library owns the rx_buf/tx_buf we keep static.
     */
#ifdef WOLFMQTT_V5
    if (mc_connect.ack.props != NULL) {
        MqttProps_Free(mc_connect.ack.props);
        mc_connect.ack.props = NULL;
    }
#endif

    return 0;
}
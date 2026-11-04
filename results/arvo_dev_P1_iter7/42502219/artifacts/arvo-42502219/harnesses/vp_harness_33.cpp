#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H5: MqttDecode_Auth (MQTT v5 AUTH).
 *
 * Route: MqttClient_Auth() -> MqttClient_WaitType() -> MqttPacket_Read()
 *        -> MqttClient_DecodePacket() -> MqttDecode_Auth()
 *        -> MqttDecode_Props() -> MqttDecode_Vbi().
 *
 * AUTH (packet type 0xF0) is a v5-only packet whose body is
 *   <reason code> <props VBI> <properties...>.  MqttDecode_Auth repeats the
 *   same unchecked prop_len / per-property-length pattern as DISCONNECT, so
 *   feeding an AUTH frame whose property length / property body runs past the
 *   received data exercises the same root cause on a *different* decoder and a
 *   different public entry point (MqttClient_Auth) than any accepted harness.
 *
 * We build the AUTH container header ourselves (type nibble 0xF0) and splice
 * the fuzz bytes into the remaining-length / reason / props / property fields,
 * so the fuzzer starts inside the AUTH dialect.  The recorded PoC bytes still
 * flow through unchanged as the net-read stream, keeping it a valid seed.
 */

/* ---- fuzz-driven in-memory net stream ---------------------------------- */

namespace {

struct FuzzStream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FuzzStream g_stream;

} /* namespace */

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
    size_t avail = (g_stream.pos < g_stream.size)
                       ? (g_stream.size - g_stream.pos) : 0;
    if (avail == 0) {
        /* No more data: signal error so the client stops waiting rather than
         * spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail)
        n = avail;
    memcpy(buf, g_stream.data + g_stream.pos, n);
    g_stream.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded; we never actually send. */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- persistent library objects ---------------------------------------- */

namespace {

struct Harness {
    MqttClient client;
    MqttNet    net;
    byte*      tx_buf;
    byte*      rx_buf;
    int        tx_len;
    int        rx_len;
    bool       ok;

    Harness() : tx_buf(nullptr), rx_buf(nullptr),
                tx_len(2048), rx_len(2048), ok(false) {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        tx_buf = (byte*)malloc(tx_len);
        rx_buf = (byte*)malloc(rx_len);
        if (!tx_buf || !rx_buf)
            return;

        net.connect    = fuzz_connect;
        net.read       = fuzz_recv;
        net.write      = fuzz_write;
        net.disconnect = fuzz_disconnect;
        net.context    = nullptr;

        int rc = MqttClient_Init(&client, &net, nullptr,
                                 tx_buf, tx_len,
                                 rx_buf, rx_len,
                                 1000 /*cmd timeout ms*/);
        if (rc != MQTT_CODE_SUCCESS)
            return;

#ifdef WOLFMQTT_V5
        /* Properties are only decoded for v5; force v5 so AUTH reaches
         * MqttDecode_Props. */
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        ok = true;
    }
};

Harness& harness() {
    static Harness h;
    return h;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    Harness& h = harness();
    if (!h.ok)
        return 0;

    if (size < 4)
        return 0;

    /* Reset per-input client packet state so each run starts clean. */
    h.client.packet.stat = MQTT_PK_BEGIN;
#ifdef WOLFMQTT_V5
    h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
    /* Reset the message stat so WaitType starts from BEGIN. */
    memset(&h.client.msg, 0, sizeof(h.client.msg));

    /*
     * Build an AUTH v5 container from the fuzz bytes.
     *
     * Wire layout we synthesise:
     *   byte 0 : fixed header type/flags = 0xF0  (AUTH, flags 0)
     *   byte 1.. : remaining-length VBI (carved from fuzz bytes)
     *   then     : reason code (1 byte) + props VBI + property bytes
     *
     * We take the very first fuzz byte as the AUTH "remaining length" low
     * value so libFuzzer owns that field directly (whole range), and feed the
     * rest of the fuzz input as the body.  This lets remain_len be
     * inconsistent with the bytes actually supplied — the precondition for the
     * Vbi wrap in MqttDecode_Props.
     */
    size_t cap = size + 8;
    byte* frame = (byte*)malloc(cap);
    if (!frame)
        return 0;

    size_t fp = 0;
    frame[fp++] = (byte)(MQTT_PACKET_TYPE_AUTH << 4); /* 0xF0 */

    /* remaining length: carve a 1-byte VBI (< 0x80) from the fuzz input,
     * leaving the fuzzer free to drive it to any value, including values that
     * do not match the body length that follows. */
    byte remain_vbi = (byte)(data[0] & 0x7F);
    frame[fp++] = remain_vbi;

    /* Body: splice the remaining fuzz bytes verbatim.  These become:
     *   reason code, props-length VBI, and the property stream that
     *   MqttDecode_Auth -> MqttDecode_Props -> MqttDecode_Vbi walk. */
    size_t body_len = size - 1;
    if (body_len > 0) {
        memcpy(frame + fp, data + 1, body_len);
        fp += body_len;
    }

    g_stream.data = frame;
    g_stream.size = fp;
    g_stream.pos  = 0;

    /* Drive the AUTH public entry point.  MqttClient_Auth sends (ignored by
     * our write stub) then waits for the AUTH response, which is exactly the
     * frame we just staged in the net stream.  That wait path runs
     * MqttDecode_Auth on our v5 AUTH container. */
    MqttAuth auth;
    memset(&auth, 0, sizeof(auth));
#ifdef WOLFMQTT_V5
    auth.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    int rc = MqttClient_Auth(&h.client, &auth);
    (void)rc;

#ifdef WOLFMQTT_V5
    /* Free any properties the decode may have attached. */
    if (auth.props != nullptr) {
        MqttProps_Free(auth.props);
        auth.props = nullptr;
    }
#endif

    free(frame);
    g_stream.data = nullptr;
    g_stream.size = 0;
    g_stream.pos  = 0;

    return 0;
}
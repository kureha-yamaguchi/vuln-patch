#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- global fuzz-input feed state (used by the net recv callback) ---- */
namespace {
    const uint8_t* g_data = nullptr;
    size_t         g_size = 0;
    size_t         g_off  = 0;

    MqttClient g_client;
    MqttNet    g_net;
    uint8_t*   g_tx_buf = nullptr;
    uint8_t*   g_rx_buf = nullptr;
    const int  kBufSize = 1024;
    bool       g_inited = false;
}

/* Feed the fuzz bytes to the library as if they arrived from the socket.
 * This mirrors the reference harness mqtt_recv: it hands raw input bytes
 * straight into the library's rx path (no length prefix, no re-encoding). */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) return 0;
    if (g_off >= g_size) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_size - g_off;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_data + g_off, n);
    g_off += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}

static int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static void init_once(void)
{
    if (g_inited) return;

    g_tx_buf = (uint8_t*)malloc(kBufSize);
    g_rx_buf = (uint8_t*)malloc(kBufSize);

    memset(&g_net, 0, sizeof(g_net));
    g_net.connect    = fuzz_connect;
    g_net.read       = fuzz_recv;
    g_net.write      = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context    = nullptr;

    memset(&g_client, 0, sizeof(g_client));
    MqttClient_Init(&g_client, &g_net, NULL,
                    g_tx_buf, kBufSize,
                    g_rx_buf, kBufSize,
                    1000);

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property-decoding paths are taken */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_inited = true;
}

/* Reset per-call parse state so each input starts clean but the
 * library still owns its rx/tx buffers. */
static void reset_state(void)
{
    g_client.packet.stat   = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.read.pos      = 0;
    g_client.read.len      = 0;
    memset(&g_client.msg, 0, sizeof(g_client.msg));
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    init_once();

    /* ---------------------------------------------------------------
     * ANCHOR: feed the raw bytes straight through the socket recv path
     * exactly as the reference harness does (mqtt_recv -> rx_buf).
     * The recorded PoC's first byte is 0x40; here we build a v5
     * DISCONNECT container (H7) in the first half so the fuzzer starts
     * inside the right dialect, then also replay the raw input so the
     * recorded PoC still reaches MqttDecode_Disconnect/Vbi.
     * --------------------------------------------------------------- */

    /* ---- Route A: scaffolded v5 DISCONNECT with inflated remaining-len ---
     * Carve the controlling fields explicitly from the fuzz bytes and
     * hand libFuzzer the full range (no clamping to safe values). */
    {
        std::vector<uint8_t> pkt;
        pkt.reserve(size + 16);

        /* Fixed header: DISCONNECT packet type (0xE0). */
        pkt.push_back(0xE0);

        /* Remaining-length VBI: OWNED BY FUZZER.
         * Take up to 4 bytes from the input so the fuzzer can drive the
         * claimed length arbitrarily larger (or smaller) than the bytes
         * we actually supply -- this is the violated field for H7. */
        size_t cursor = 0;
        uint32_t rl_bytes = 0;
        if (size > 0) rl_bytes = (uint32_t)(data[0] % 4) + 1;
        else          rl_bytes = 1;
        for (uint32_t i = 0; i < rl_bytes; i++) {
            uint8_t b = (cursor < size) ? data[cursor] : 0x00;
            cursor++;
            /* continuation bit set on all but last encoded byte */
            if (i + 1 < rl_bytes) b |= 0x80; else b &= 0x7F;
            pkt.push_back(b);
        }

        /* Reason code byte (owned by fuzzer). */
        pkt.push_back(cursor < size ? data[cursor] : 0x00);
        cursor++;

        /* Property-length VBI + property bytes: splice the remainder of
         * the fuzz input so the per-property lengths are fuzzer owned. */
        for (; cursor < size; cursor++) {
            pkt.push_back(data[cursor]);
        }

        /* Make sure it fits the rx buffer the library owns. */
        size_t copylen = pkt.size();
        if (copylen > (size_t)kBufSize) copylen = (size_t)kBufSize;

        g_data = pkt.data();
        g_size = copylen;
        g_off  = 0;

        reset_state();
        (void)MqttClient_WaitMessage(&g_client, 1000);
    }

    /* ---- Route B: ANCHOR -- replay the raw PoC bytes verbatim through
     * the same public entry point so the recorded seed still drives the
     * known DISCONNECT path (first byte 0x40 = PUBACK family, etc.). */
    {
        size_t copylen = size;
        if (copylen > (size_t)kBufSize) copylen = (size_t)kBufSize;

        g_data = data;
        g_size = copylen;
        g_off  = 0;

        reset_state();
        (void)MqttClient_WaitMessage(&g_client, 1000);
    }

    return 0;
}
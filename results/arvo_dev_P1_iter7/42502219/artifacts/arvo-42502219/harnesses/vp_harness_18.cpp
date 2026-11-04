#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* State for the recv callback: serve the fuzz bytes as the network stream,
 * exactly like the reference harness's mqtt_recv does. */
namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FuzzState g_state;

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remaining = (g_state.pos < g_state.size)
                        ? (g_state.size - g_state.pos) : 0;
    if (remaining == 0) {
        /* No more data: signal a read timeout so the client stops cleanly
         * rather than spinning. */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining)
        n = remaining;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Persistent library state, initialised once. */
struct Harness {
    MqttClient client;
    MqttNet    net;
    byte*      tx_buf;
    byte*      rx_buf;
    int        tx_len;
    int        rx_len;
    bool       inited;
};

Harness g_h = {};

bool EnsureInit()
{
    if (g_h.inited)
        return true;

    g_h.rx_len = 1024;
    g_h.tx_len = 1024;
    g_h.rx_buf = (byte*)malloc(g_h.rx_len);
    g_h.tx_buf = (byte*)malloc(g_h.tx_len);
    if (g_h.rx_buf == nullptr || g_h.tx_buf == nullptr)
        return false;

    memset(&g_h.net, 0, sizeof(g_h.net));
    g_h.net.connect    = fuzz_connect;
    g_h.net.read       = fuzz_recv;
    g_h.net.write      = fuzz_write;
    g_h.net.disconnect = fuzz_disconnect;
    g_h.net.context    = &g_h;

    int rc = MqttClient_Init(&g_h.client, &g_h.net,
                             nullptr /* msg_cb */,
                             g_h.tx_buf, g_h.tx_len,
                             g_h.rx_buf, g_h.rx_len,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    /* v5 so that properties are decoded (H3: MQTT v5 PUBLISH). */
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_h.inited = true;
    return true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    if (!EnsureInit())
        return 0;

    /* Reset the stream to the fuzz bytes. This is the SAME byte-to-API
     * mapping the reference harness uses: the raw bytes are the network
     * packet served to MqttPacket_Read / MqttClient_DecodePacket. The PoC
     * first byte 0x40 (DISCONNECT) will go down MqttDecode_Disconnect; a
     * PUBLISH frame (0x3x) goes down MqttDecode_Publish (H3). The fuzzer is
     * free to mutate the type nibble and all length/property fields. */
    g_state.data = data;
    g_state.size = size;
    g_state.pos  = 0;

    /* Reset per-input client message/packet state so each call starts fresh
     * at MQTT_MSG_BEGIN and re-reads from the start of the stream. */
    memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));
    g_h.client.packet.buf_len = 0;
    g_h.client.packet.stat    = MQTT_PK_BEGIN;
    g_h.client.read.pos       = 0;
    g_h.client.read.len       = 0;
    g_h.client.write.pos      = 0;
    g_h.client.write.len      = 0;

    /* Anchor: drive the raw packet bytes through the full decode pipeline.
     * This reaches MqttClient_WaitType -> MqttClient_DecodePacket ->
     * MqttDecode_{Publish,Disconnect,...} -> MqttDecode_Props ->
     * MqttDecode_Vbi, exactly the crash call chain. For a 0x3x PUBLISH
     * first byte this takes the H3 route through MqttDecode_Publish. */
    (void)MqttClient_WaitMessage(&g_h.client, 0 /* timeout_ms */);

    /* Do NOT free client->msg.*.props here: ownership of any decoded
     * property list stays with the library's msg union, and freeing the
     * wrong union member (as a previous version did) is harness misuse.
     * The library reuses and overwrites client->msg on the next input. */

    return 0;
}
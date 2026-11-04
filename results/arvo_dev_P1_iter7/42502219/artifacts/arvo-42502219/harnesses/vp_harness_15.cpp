#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Global harness state: a single recv stream fed verbatim from (data,size),
 * mirroring the reference harness's mqtt_recv which pulls bytes from the
 * fuzzer input and hands them to the library's packet reader. */
namespace {

struct Harness {
    MqttClient  client;
    MqttNet     net;
    uint8_t    *tx_buf = nullptr;
    uint8_t    *rx_buf = nullptr;
    int         tx_len = 0;
    int         rx_len = 0;

    const uint8_t *stream = nullptr;
    size_t         stream_size = 0;
    size_t         stream_pos  = 0;

    bool initialized = false;
};

Harness g_h;

/* ---- Net callbacks ---- */

int cb_connect(void *context, const char *host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int cb_recv(void *context, byte *buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t avail = g_h.stream_size - g_h.stream_pos;
    if (avail == 0) {
        /* No more data: signal error so the client stops waiting rather
         * than spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    int n = buf_len;
    if ((size_t)n > avail)
        n = (int)avail;

    memcpy(buf, g_h.stream + g_h.stream_pos, (size_t)n);
    g_h.stream_pos += (size_t)n;
    return n;
}

int cb_write(void *context, const byte *buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend we wrote everything. */
    return buf_len;
}

int cb_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

bool ensure_init()
{
    if (g_h.initialized)
        return true;

    memset(&g_h.client, 0, sizeof(g_h.client));
    memset(&g_h.net, 0, sizeof(g_h.net));

    g_h.tx_len = 1024;
    g_h.rx_len = 1024;
    g_h.tx_buf = (uint8_t*)malloc(g_h.tx_len);
    g_h.rx_buf = (uint8_t*)malloc(g_h.rx_len);
    if (!g_h.tx_buf || !g_h.rx_buf)
        return false;

    g_h.net.connect    = cb_connect;
    g_h.net.read       = cb_recv;
    g_h.net.write      = cb_write;
    g_h.net.disconnect = cb_disconnect;
    g_h.net.context    = &g_h;

    int rc = MqttClient_Init(&g_h.client, &g_h.net,
                             nullptr, /* msg callback */
                             g_h.tx_buf, g_h.tx_len,
                             g_h.rx_buf, g_h.rx_len,
                             1000 /* timeout */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

    g_h.initialized = true;
    return true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return 0;

    if (!ensure_init())
        return 0;

    /* Reset the per-input recv stream: feed (data,size) VERBATIM so the
     * recorded PoC lands at the exact same byte offsets the reference
     * harness delivered them.  No prefix, no re-encoding, no length word. */
    g_h.stream      = data;
    g_h.stream_size = size;
    g_h.stream_pos  = 0;

    /* Reset client message/packet decode state so each input starts fresh
     * at MQTT_MSG_BEGIN.  The MqttObject union starts zeroed; the first
     * field of every member is MqttMsgStat (an enum/int at offset 0), so
     * zeroing the union sets the state to MQTT_MSG_BEGIN (==0). */
    memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));
    memset(&g_h.client.packet, 0, sizeof(g_h.client.packet));
    g_h.client.read.pos = 0;
    g_h.client.read.len = 0;

    /* Negotiate MQTT v5 so the property-decoding branch (MqttDecode_Props /
     * MqttDecode_Vbi over the props VBI) is taken for PUBLISH, DISCONNECT,
     * etc.  This is the dialect in which the root-cause assumption lives. */
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Drive the uncovered public entry point into the decode region.
     * MqttClient_WaitMessage -> WaitMessage_ex -> WaitType ->
     * MqttPacket_Read (fills rx_buf from our stream) -> DecodePacket ->
     * MqttDecode_Publish / MqttDecode_Disconnect / ... -> MqttDecode_Props
     * -> MqttDecode_Vbi.  The packet type nibble in data[0] selects which
     * decoder runs, so fuzzer mutations explore PUBLISH (0x3x),
     * PUBACK/REC/REL/COMP (0x4x..0x7x), CONNACK (0x2x), SUBACK (0x9x),
     * AUTH (0xFx), DISCONNECT (0xEx) — all siblings of the same root cause. */
    (void)MqttClient_WaitMessage(&g_h.client, 1000);

    /* Do NOT free any props pointers here: ownership of decoded property
     * lists belongs to the library's msg union, and blindly freeing a
     * union member whose bytes were never a real property list causes a
     * harness-induced SEGV.  Leave teardown to the next reset / process
     * exit; the client is reused across inputs. */

    return 0;
}
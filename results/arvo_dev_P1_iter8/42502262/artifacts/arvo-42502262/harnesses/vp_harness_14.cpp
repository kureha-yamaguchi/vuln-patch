#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* H7: Drive execution into MqttClient_DecodePacket via MqttClient_Auth().
 *
 * Route NOT taken by any accepted harness: MqttClient_Auth is in the
 * "not yet exercised" list. Auth -> WaitType -> MqttPacket_Read reads our
 * fuzzed byte stream into client->rx_buf, then DecodePacket dispatches the
 * AUTH branch (WOLFMQTT_V5) into MqttDecode_Auth, which trusts the wire
 * reason-code / V5 property-length fields against rx_len.
 *
 * We feed (data,size) VERBATIM as the recv() stream (no re-encoding), the
 * same bytes-to-API mapping the reference harness uses so the recorded PoC
 * remains a valid seed; we only prepend a tiny AUTH fixed-header so the
 * library starts inside the AUTH dialect and the fuzzer's mutations of the
 * payload own the reason code and property length.
 */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

/* Per-input recv cursor, consumed by the net callback. */
static FuzzState g_state;

/* Prepended synthetic header making the first read an AUTH packet.
 * MQTT_PACKET_TYPE_AUTH << 4 for the type nibble; remaining length is a
 * single VBI byte that the fuzzer can also reach by mutating here. */
static uint8_t  g_prefix[8];
static size_t   g_prefix_len = 0;
static size_t   g_prefix_pos = 0;

int fuzz_connect(void* /*context*/, const char* /*host*/, word16 /*port*/,
                 int /*timeout_ms*/)
{
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* /*context*/, byte* buf, int buf_len, int /*timeout_ms*/)
{
    if (buf_len <= 0) {
        return 0;
    }
    int written = 0;

    /* First serve the synthetic AUTH header. */
    while (g_prefix_pos < g_prefix_len && written < buf_len) {
        buf[written++] = g_prefix[g_prefix_pos++];
    }
    if (written > 0) {
        return written;
    }

    /* Then serve the fuzz payload verbatim. */
    if (g_state.pos >= g_state.size) {
        /* No more data: signal a read error to unwind cleanly. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_state.size - g_state.pos;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

int fuzz_write(void* /*context*/, const byte* /*buf*/, int buf_len,
               int /*timeout_ms*/)
{
    /* Pretend everything was written. */
    return buf_len;
}

int fuzz_disconnect(void* /*context*/)
{
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    /* Buffers sized like the reference harness's network buffers. */
    static const int kBufSize = 1024;
    byte* tx_buf = (byte*)malloc(kBufSize);
    byte* rx_buf = (byte*)malloc(kBufSize);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = nullptr;

    /* Carve a one-byte VBI remaining-length from the fuzz input; give the
     * whole range to the fuzzer (do NOT clamp to a "safe" value). The AUTH
     * decode trusts this against the actually-received rx_len. */
    uint8_t declared_remlen = data[0];

    g_prefix_len = 0;
    g_prefix[g_prefix_len++] =
        (uint8_t)(MQTT_PACKET_TYPE_AUTH << 4); /* type nibble = AUTH */
    g_prefix[g_prefix_len++] = (uint8_t)(declared_remlen & 0x7F);
    g_prefix_pos = 0;

    /* Remaining bytes are the AUTH payload stream, fed verbatim. */
    g_state.data = data + 1;
    g_state.size = size - 1;
    g_state.pos  = 0;

    int rc = MqttClient_Init(&client, &net, nullptr,
                             tx_buf, kBufSize, rx_buf, kBufSize,
                             5000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    MqttAuth auth;
    memset(&auth, 0, sizeof(auth));
#ifdef WOLFMQTT_V5
    auth.protocol_level = client.protocol_level;
#endif
    /* Begin so WaitType performs a fresh read of our AUTH stream. */
    auth.stat = MQTT_MSG_BEGIN;

    try {
        /* Route-in that no accepted harness uses: MqttClient_Auth ->
         * WaitType -> DecodePacket (AUTH branch) -> MqttDecode_Auth. */
        (void)MqttClient_Auth(&client, &auth);
    } catch (...) {
        /* Mirror the project's own fuzz target: swallow and bail. */
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Release any properties the decode may have allocated; do not touch
     * buffers the client still owns. */
    try {
        if (auth.props != nullptr) {
            MqttClient_PropsFree(auth.props);
        }
    } catch (...) {
        /* ignore */
    }
#endif

    free(tx_buf);
    free(rx_buf);
    return 0;
}
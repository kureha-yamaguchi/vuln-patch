#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H5: drive MqttClient_WaitType through MqttClient_Ping_ex.
 *
 * Ping_ex -> MqttClient_WaitType(MQTT_MSG_WAIT) -> MqttPacket_Read sets
 * client->packet.buf_len = rc (the recv'd length) -> MqttClient_DecodePacket
 * with buf_len = rc. The decoders assume the remaining-length / per-field
 * lengths parsed out of rx_buf never exceed the actual rx allocation.
 *
 * This harness lets the fuzzer control:
 *   - the packet type nibble (rx_buf[0]) -> which decoder DecodePacket dispatches
 *   - the fixed-header remaining-length varint
 *   - all subsequent packet bytes
 *
 * The rx buffer is intentionally SMALL so an oversized declared length drives a
 * write/read past the end (the common funnel reached by every public entry).
 * Unlike the PoC route (Unsubscribe), we reach WaitType via Ping_ex, a path no
 * accepted harness takes.
 *
 * The recorded PoC's bytes are fed straight into rx_buf via the mock recv,
 * preserving the bytes-to-API mapping (raw stream, no re-encoding).
 */

/* A smallish rx buffer so declared lengths can exceed it. The PoC and mutants
 * stream in through the mock recv below. */
#define HARNESS_RX_SIZE 128
#define HARNESS_TX_SIZE 1024

namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

/* Mock transport: hand out the fuzz bytes to recv requests. */
int cb_connect(void* /*ctx*/, const char* /*host*/, word16 /*port*/,
               int /*timeout_ms*/) {
    return MQTT_CODE_SUCCESS;
}

int cb_recv(void* ctx, byte* buf, int buf_len, int /*timeout_ms*/) {
    FeedState* fs = static_cast<FeedState*>(ctx);
    if (fs == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (fs->pos >= fs->size) {
        /* Nothing left; signal a read error so WaitType bails rather than
         * spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = fs->size - fs->pos;
    size_t n = (size_t)buf_len;
    if (n > avail) {
        n = avail;
    }
    memcpy(buf, fs->data + fs->pos, n);
    fs->pos += n;
    return (int)n;
}

int cb_write(void* /*ctx*/, const byte* /*buf*/, int buf_len,
             int /*timeout_ms*/) {
    /* Pretend everything was written. */
    return buf_len;
}

int cb_disconnect(void* /*ctx*/) {
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a couple of bytes to form an MQTT fixed header. */
    if (size < 2) {
        return 0;
    }

    /* --- Build the receive stream in a harness-owned buffer ---
     *
     * Anchor on the raw fuzz bytes exactly (same mapping as the reference
     * harness's recv path), but splice the header fields that steer the decoder
     * so libFuzzer starts "inside the right dialect":
     *   stream[0] : packet type nibble | flags  (carved from data[0])
     *   stream[1..]: remaining-length varint + payload (carved from data)
     *
     * We mostly pass the fuzz bytes straight through; only byte 0 is forced to
     * carry a valid-ish MQTT type nibble so DecodePacket dispatches to a real
     * decoder instead of returning early. The fuzzer still owns the low/high
     * nibble bits and every following byte. */
    size_t stream_len = size;
    uint8_t* stream = static_cast<uint8_t*>(malloc(stream_len));
    if (stream == nullptr) {
        return 0;
    }
    memcpy(stream, data, stream_len);

    /* Keep the type nibble in the valid MQTT range [1..15] so we land in a
     * dispatch case, but leave flags/QoS bits to the fuzzer. If the carved
     * nibble is 0 (RESERVED), bump it so we exercise an actual decoder. */
    if (((stream[0] >> 4) & 0x0F) == 0) {
        stream[0] = (uint8_t)((stream[0] & 0x0F) | ((data[0] & 0x0F) << 4) |
                              0x10);
    }

    FeedState fs;
    fs.data = stream;
    fs.size = stream_len;
    fs.pos = 0;

    /* --- Set up the client with a deliberately small rx buffer --- */
    static uint8_t tx_buf[HARNESS_TX_SIZE];
    static uint8_t rx_buf[HARNESS_RX_SIZE];

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = cb_connect;
    net.read = cb_recv;
    net.write = cb_write;
    net.disconnect = cb_disconnect;
    net.context = &fs;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, HARNESS_TX_SIZE,
                             rx_buf, HARNESS_RX_SIZE,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(stream);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Exercise the V5 property-decode paths too; the fuzzer picks the level. */
    client.protocol_level = (data[1] & 0x01) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                             : MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* --- Route in: Ping_ex drives WaitType -> MqttPacket_Read ->
     * MqttClient_DecodePacket with buf_len taken straight from recv. ---
     *
     * This is the H5 funnel: whatever packet type nibble the fuzzer placed in
     * stream[0], DecodePacket dispatches to the matching MqttDecode_* routine
     * which trusts the parsed length fields against the small rx_buf. */
    MqttPing ping;
    memset(&ping, 0, sizeof(ping));

    (void)MqttClient_Ping_ex(&client, &ping);

    /* If the first attempt consumed the stream cleanly, try a second drive
     * through a different public entry that shares the same funnel, so the
     * fuzzer can reach the re-entrant / state-machine paths too. We reset the
     * stream position so the same bytes get re-parsed from a fresh WAIT state. */
    if (fs.pos < fs.size) {
        /* There are still bytes left; keep going from where recv left off. */
        MqttPing ping2;
        memset(&ping2, 0, sizeof(ping2));
        (void)MqttClient_Ping_ex(&client, &ping2);
    }

#ifdef WOLFMQTT_V5
    /* Clean up any properties the decoder may have allocated. */
    if (ping.props != NULL) {
        (void)MqttClient_PropsFree(ping.props);
    }
#endif

    free(stream);
    return 0;
}
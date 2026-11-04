#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// Per-input recv stream state. The library pulls bytes from here via the
// MqttNet recv callback; we feed it the fuzzed bytes verbatim (same mapping
// as the reference harness: raw bytes become the incoming wire stream).
namespace {
struct RecvStream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

RecvStream g_recv;

int mqtt_connect_cb(void* context, const char* host, word16 port,
                    int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_recv.pos < g_recv.size) ? (g_recv.size - g_recv.pos) : 0;
    if (avail == 0) {
        /* No more data: signal error so the library stops waiting. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_recv.data + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

int mqtt_write_cb(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written so the client proceeds to the wait. */
    return buf_len;
}

int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    /* Container shaping: this harness anchors on the PING_RESP route.
     * MqttClient_Ping_ex sends a PING_REQ then waits (WaitType ->
     * MqttPacket_Read -> MqttClient_DecodePacket) for the response.
     * The PoC bytes become the recv stream the library decodes.
     *
     * Byte[0] low nibble selects the packet type nibble that will be built
     * into the first wire header byte, so the fuzzer can steer which decode
     * branch DecodePacket takes (PING_RESP by default, or another type to
     * exercise a sibling branch). The rest of the bytes own the fixed-header
     * remaining-length VBI and the payload fields unmodified. */

    uint8_t type_sel = data[0] & 0x0F;
    if (type_sel == 0) {
        /* Default to PING_RESP (13) when the carved selector is reserved. */
        type_sel = MQTT_PACKET_TYPE_PING_RESP;
    }

    /* Build the wire stream: a crafted first header byte (type nibble << 4
     * plus any flag bits from byte[0] high nibble), then the remaining fuzz
     * bytes verbatim as the remaining-length VBI + payload. */
    std::vector<uint8_t> stream;
    stream.reserve(size);
    uint8_t hdr = (uint8_t)((type_sel << 4) | (data[0] >> 4));
    stream.push_back(hdr);
    stream.insert(stream.end(), data + 1, data + size);

    g_recv.data = stream.data();
    g_recv.size = stream.size();
    g_recv.pos = 0;

    /* Per-input client and buffers. Keep buffers heap-allocated and sized to
     * the sanitizer's granularity so an off-by-one write is detectable. */
    static const int kTxLen = 1024;
    int rxLen = (int)stream.size();
    if (rxLen < MQTT_PACKET_HEADER_MIN_SIZE) rxLen = MQTT_PACKET_HEADER_MIN_SIZE;

    byte* txBuf = (byte*)malloc(kTxLen);
    byte* rxBuf = (byte*)malloc((size_t)rxLen);
    if (!txBuf || !rxBuf) {
        free(txBuf);
        free(rxBuf);
        return 0;
    }
    memset(txBuf, 0, kTxLen);
    memset(rxBuf, 0, (size_t)rxLen);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = &client;

    try {
        int rc = MqttClient_Init(&client, &net, NULL,
                                 txBuf, kTxLen, rxBuf, rxLen, 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            free(txBuf);
            free(rxBuf);
            return 0;
        }

#ifdef WOLFMQTT_V5
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        /* NEW ROUTE: drive the ping entry point (MqttClient_Ping_ex), a
         * caller of MqttClient_WaitType not exercised by the unsubscribe PoC.
         * WaitType waits for PING_RESP and decodes whatever type nibble we
         * placed on the wire, running DecodePacket with fuzzed remaining
         * length over the rx buffer. */
        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        ping.stat = MQTT_MSG_BEGIN;

        rc = MqttClient_Ping_ex(&client, &ping);
        (void)rc;

        /* Exercise a couple of the not-yet-covered region helpers on the
         * decoded state so the new route does real work before/after the
         * anchored decode. These are pure/trivial and safe to call. */
        const char* d = MqttPacket_TypeDesc(
            (MqttPacketType)type_sel);
        (void)d;
        const char* s = MqttClient_ReturnCodeToString(rc);
        (void)s;

    } catch (...) {
        free(txBuf);
        free(rxBuf);
        return 0;
    }

    free(txBuf);
    free(rxBuf);
    return 0;
}
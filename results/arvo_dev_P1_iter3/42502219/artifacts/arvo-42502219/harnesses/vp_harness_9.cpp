#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

/* Network feed state: the fuzz bytes are presented to the client as the
 * received packet stream, mirroring the reference harness' recv() path. */
namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FeedState g_feed;

static int fuzz_connect(void* /*context*/, const char* /*host*/,
                        word16 /*port*/, int /*timeout_ms*/) {
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* /*context*/, byte* buf, int buf_len,
                     int /*timeout_ms*/) {
    if (buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t remain = g_feed.size - g_feed.off;
    if (remain == 0) {
        /* No more bytes -> emulate a read error so client stops looping. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;

    memcpy(buf, g_feed.data + g_feed.off, n);
    g_feed.off += n;
    return (int)n;
}

static int fuzz_write(void* /*context*/, const byte* /*buf*/, int buf_len,
                      int /*timeout_ms*/) {
    return buf_len;
}

static int fuzz_disconnect(void* /*context*/) {
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a minimal fixed header. */
    if (size < 2)
        return 0;

    /* ---- Build a working copy of the fuzz bytes. ----
     * ANCHOR: keep the bytes-to-API mapping identical to the reference
     * harness (the raw stream is what the client reads as a packet), so the
     * recorded PoC remains a valid seed. EXPLORE: force the packet type byte
     * to CONNECT_ACK (0x20) so MqttClient_DecodePacket dispatches to
     * MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi, the H3
     * sibling route the DISCONNECT PoC never visits. The remaining bytes
     * (remain_len VBI, ack flags, reason code, props_len VBI and the property
     * block) are left entirely under libFuzzer's control so the controlling
     * fields are not clamped to anything safe. */
    std::vector<uint8_t> pkt(data, data + size);

    /* CONNECT_ACK header: type nibble 0x2, flags 0. */
    pkt[0] = (uint8_t)MQTT_PACKET_TYPE_CONNECT_ACK << 4;

    /* ---- Route A: direct public decoder on the raw bytes. ----
     * Drive the exact same buffer straight into the public MqttDecode_ConnectAck
     * entry point. This reaches MqttDecode_Props/MqttDecode_Vbi with rx_buf_len
     * == size (the attacker-controlled total length) and exercises the per-field
     * bound assumption without any client-layer length adjustment. This is a
     * project function no accepted harness calls. */
    {
        MqttConnectAck connect_ack;
        memset(&connect_ack, 0, sizeof(connect_ack));
#ifdef WOLFMQTT_V5
        connect_ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
#endif
        /* rx_buf_len is signed int in the API; pass the real length through. */
        int len = (int)(size > (size_t)0x7fffffff ? 0x7fffffff : size);
        (void)MqttDecode_ConnectAck(pkt.data(), len, &connect_ack);
#ifdef WOLFMQTT_V5
        if (connect_ack.props != NULL) {
            MqttProps_Free(connect_ack.props);
        }
#endif
    }

    /* ---- Route B: full client WaitMessage path. ----
     * Set up a real MqttClient whose network recv callback replays the same
     * forced-CONNECT_ACK byte stream, then call the public MqttClient_WaitMessage.
     * This walks MqttClient_WaitType -> MqttClient_DecodePacket ->
     * MqttDecode_ConnectAck along the same chain the original crash used but via
     * a different packet type, so on a fixed build the fuzzer continues
     * exploring this path. */
    {
        g_feed.data = pkt.data();
        g_feed.size = pkt.size();
        g_feed.off  = 0;

        MqttClient client;
        MqttNet net;
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        net.connect    = fuzz_connect;
        net.read       = fuzz_recv;
        net.write      = fuzz_write;
        net.disconnect = fuzz_disconnect;
        net.context    = &client;

        /* Buffers large enough to hold the whole fuzz stream plus slack. */
        size_t bufsz = pkt.size() + 16;
        if (bufsz < 64) bufsz = 64;
        std::vector<uint8_t> tx_buf(bufsz, 0);
        std::vector<uint8_t> rx_buf(bufsz, 0);

        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx_buf.data(), (int)tx_buf.size(),
                                 rx_buf.data(), (int)rx_buf.size(),
                                 1000);
        if (rc == MQTT_CODE_SUCCESS) {
#ifdef WOLFMQTT_V5
            client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
#endif
            /* Public entry point that fans into the crash region. */
            (void)MqttClient_WaitMessage(&client, 1000);

            MqttClient_DeInit(&client);
        }
    }

    return 0;
}
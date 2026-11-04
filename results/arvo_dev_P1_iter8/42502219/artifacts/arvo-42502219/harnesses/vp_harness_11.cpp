#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* State object feeding fuzz bytes into the recv callback, mirroring the
 * reference harness's mqtt_recv -> fuzzer->recv() path. */
namespace {

struct RecvState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static RecvState g_recv;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remaining = g_recv.size - g_recv.pos;
    if (remaining == 0) {
        /* No more data: signal error so the client stops reading. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;
    memcpy(buf, g_recv.data + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb_dummy(MqttClient* client, MqttMessage* message,
                        byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    static const int kBufSize = 1024;
    static byte* tx_buf = nullptr;
    static byte* rx_buf = nullptr;
    if (tx_buf == nullptr) {
        tx_buf = (byte*)malloc(kBufSize);
        rx_buf = (byte*)malloc(kBufSize);
        if (tx_buf == nullptr || rx_buf == nullptr) return 0;
    }

    /* Carve one control byte for exploration: force the packet type so the
     * same property-block parser is reached from CONNACK (H2) as well as
     * whatever type the raw bytes already select (anchors the PoC). */
    uint8_t mode = data[0];

    /* The payload fed to the recv callback. Keep the mapping of the raw
     * fuzz bytes straight through to rx_buf as the reference harness does. */
    const uint8_t* payload = data;
    size_t payload_size = size;

    /* For the CONNACK exploration variant, rewrite the leading header byte
     * to force MQTT_PACKET_TYPE_CONNECT_ACK dispatch while keeping all the
     * remaining bytes (remaining-length, flags, reason, props_len, props)
     * exactly as the fuzzer produced them. We allocate a scratch copy so we
     * never mutate the fuzzer's buffer. */
    static byte* scratch = nullptr;
    if (scratch == nullptr) {
        scratch = (byte*)malloc(kBufSize + 8);
        if (scratch == nullptr) return 0;
    }

    size_t copy_n = payload_size;
    if (copy_n > (size_t)(kBufSize + 8)) copy_n = (size_t)(kBufSize + 8);
    memcpy(scratch, payload, copy_n);

    /* 0x20 == MQTT_PACKET_TYPE_CONNECT_ACK << 4. Keep PoC-anchoring behaviour:
     * only rewrite the type for roughly half the inputs (mode bit), so the
     * raw PoC (first byte 0x40 -> type 4) is still exercised unchanged. */
    bool force_connack = (mode & 0x01) != 0;
    if (force_connack) {
        /* Preserve the low-nibble flags, set the high nibble to CONNACK. */
        scratch[0] = (byte)((MQTT_PACKET_TYPE_CONNECT_ACK << 4) |
                            (scratch[0] & 0x0F));
    }

    const uint8_t* feed = force_connack ? scratch : payload;
    size_t feed_size = force_connack ? copy_n : payload_size;

    MqttClient client;
    MqttNet net;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = nullptr;

    try {
        int rc = MqttClient_Init(&client, &net, msg_cb_dummy,
                                 tx_buf, kBufSize, rx_buf, kBufSize,
                                 1000 /* cmd timeout ms */);
        if (rc != MQTT_CODE_SUCCESS) {
            return 0;
        }
    } catch (...) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property-parsing paths are enabled so MqttDecode_Props /
     * MqttDecode_Vbi are reached from the CONNACK / DISCONNECT decoders. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Point the recv callback at our chosen byte stream. */
    g_recv.data = feed;
    g_recv.size = feed_size;
    g_recv.pos  = 0;

    /* Reset per-use packet/read state so WaitMessage starts clean. */
    client.msg.publish.stat.read = (MqttMsgStat)0;

    try {
        (void)MqttClient_WaitMessage(&client, 1000);
    } catch (...) {
        return 0;
    }

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/*
 * H2 harness: drive MqttClient_Subscribe() so that WaitType waits for a
 * SUBSCRIBE_ACK, and the fuzzer-controlled recv stream is decoded by
 * MqttDecode_SubscribeAck inside MqttClient_DecodePacket.
 *
 * The fuzz bytes ARE the inbound network stream (exactly the mapping the
 * reference harness uses: the recv callback is fed the raw fuzz input,
 * no re-encoding). We splice a SUBSCRIBE_ACK fixed header in front of a
 * fuzzer-controlled remaining-length and return-code list, leaving the
 * controlling length fields owned by libFuzzer so it can violate the
 * rx_len bound assumption.
 */

namespace {

struct FuzzRecv {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzRecv g_recv;

/* Scratch for the spliced SUBSCRIBE_ACK stream so recv() can serve it. */
static std::string g_stream;

static int net_connect(void* ctx, const char* host, word16 port, int to) {
    (void)ctx; (void)host; (void)port; (void)to;
    return MQTT_CODE_SUCCESS;
}

static int net_recv(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    if (g_recv.pos >= g_recv.size) {
        /* nothing more to give; signal error so WaitType stops cleanly */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_recv.size - g_recv.pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_recv.data + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

static int net_write(void* ctx, const byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)buf; (void)timeout_ms;
    /* Pretend the full packet was sent so the client advances to WAIT. */
    return buf_len;
}

static int net_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    /*
     * Carve a SUBSCRIBE_ACK container around the fuzz payload.
     *
     * MQTT SUBSCRIBE_ACK fixed header:
     *   byte 0: type nibble (0x90)  | flags
     *   byte 1..: Variable Byte Integer remaining length
     *   then: packet_id (2 bytes) + return-code list
     *
     * We let the fuzzer own:
     *   - the fixed-header flags (low nibble of byte 0)
     *   - the entire remaining-length VBI and the payload
     * so it can declare a remaining-length larger than what actually
     * arrives in rx_len -> the write-of-size-1 overflow site.
     */
    const uint8_t flags = data[0] & 0x0F;
    const uint8_t fixed0 = (uint8_t)((MQTT_PACKET_TYPE_SUBSCRIBE_ACK << 4) | flags);

    g_stream.clear();
    g_stream.push_back((char)fixed0);
    /* remaining-length VBI + payload comes straight from the fuzz bytes,
     * untranslated, so mutations of the recorded PoC stay valid seeds. */
    g_stream.append(reinterpret_cast<const char*>(data + 1), size - 1);

    g_recv.data = reinterpret_cast<const uint8_t*>(g_stream.data());
    g_recv.size = g_stream.size();
    g_recv.pos = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    static const int kBufSz = 1024;
    byte* tx_buf = (byte*)malloc(kBufSz);
    byte* rx_buf = (byte*)malloc(kBufSz);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    net.connect = net_connect;
    net.read = net_recv;
    net.write = net_write;
    net.disconnect = net_disconnect;
    net.context = &client;

    try {
        if (MqttClient_Init(&client, &net, NULL,
                            tx_buf, kBufSz, rx_buf, kBufSz,
                            1000) != MQTT_CODE_SUCCESS) {
            free(tx_buf);
            free(rx_buf);
            return 0;
        }

        /* Build a subscribe request so MqttClient_Subscribe will encode,
         * "send" (net_write returns full len), then WaitType for the ack. */
        MqttSubscribe subscribe;
        MqttTopic topic;
        memset(&subscribe, 0, sizeof(subscribe));
        memset(&topic, 0, sizeof(topic));

        topic.topic_filter = "a/b";
        topic.qos = MQTT_QOS_0;

        subscribe.stat = MQTT_MSG_BEGIN;
        subscribe.packet_id = 1;
        subscribe.topic_count = 1;
        subscribe.topics = &topic;

        /* This drives: Subscribe -> WaitType -> MqttPacket_Read (net_recv
         * serves our spliced stream) -> DecodePacket -> MqttDecode_SubscribeAck
         * with the fuzzer-controlled remaining-length / return-code list. */
        (void)MqttClient_Subscribe(&client, &subscribe);

    #ifdef WOLFMQTT_V5
        if (subscribe.ack.props != NULL) {
            MqttClient_PropsFree(subscribe.ack.props);
        }
    #endif
    } catch (...) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    free(tx_buf);
    free(rx_buf);
    return 0;
}
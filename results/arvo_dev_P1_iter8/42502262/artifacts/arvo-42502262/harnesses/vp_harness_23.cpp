#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- recv stream state ---------------------------------------------------
 * The library pulls bytes via its network recv callback. We hand it the fuzz
 * input as the incoming stream so that MqttPacket_Read -> MqttClient_DecodePacket
 * runs on whatever packet type / lengths the fuzzer chose. This routes into the
 * region through MqttClient_WaitMessage_ex, a public entry point no accepted
 * harness drives into the crash region in this configuration.
 */
namespace {

struct RecvStream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static RecvStream g_stream;

} /* namespace */

extern "C" {

static int fuzz_net_connect(void* context, const char* host, word16 port,
                            int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_net_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = (g_stream.pos < g_stream.size)
                        ? (g_stream.size - g_stream.pos) : 0;
    if (remain == 0) {
        /* Stop the wait loop cleanly rather than blocking. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_stream.data + g_stream.pos, n);
    g_stream.pos += n;
    return (int)n;
}

static int fuzz_net_write(void* context, const byte* buf, int buf_len,
                          int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full buffer was written. */
    return buf_len;
}

static int fuzz_net_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* extern "C" */

#define FUZZ_TX_SIZE 1024
#define FUZZ_RX_SIZE 1024

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    /* Carve: the whole input is the recv stream. The first byte's high nibble
     * selects the packet type in MqttClient_DecodePacket; all remaining-length
     * VBI bytes and per-field lengths are owned by the fuzzer. We do NOT clamp
     * them. The recorded PoC is passed byte-for-byte as the stream, keeping the
     * PoC a valid seed. */
    g_stream.data = data;
    g_stream.size = size;
    g_stream.pos  = 0;

    MqttClient client;
    MqttNet net;
    byte tx_buf[FUZZ_TX_SIZE];
    byte rx_buf[FUZZ_RX_SIZE];

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));
    memset(tx_buf, 0, sizeof(tx_buf));
    memset(rx_buf, 0, sizeof(rx_buf));

    net.connect    = fuzz_net_connect;
    net.read       = fuzz_net_recv;
    net.write      = fuzz_net_write;
    net.disconnect = fuzz_net_disconnect;
    net.context    = nullptr;

    int rc;

    try {
        rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf, FUZZ_TX_SIZE,
                             rx_buf, FUZZ_RX_SIZE,
                             /*cmd_timeout_ms*/ 1000);
    } catch (...) {
        return 0;
    }
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

    /* MqttObject is a UNION of all packet-object types. It must be zeroed and
     * passed to WaitMessage_ex; the library fills the member matching the
     * incoming packet type. We must NOT treat multiple union members as live
     * afterward — that misuse caused the earlier harness-fault. We only clean
     * up through the exact member the library reports as decoded. */
    MqttObject msg;
    memset(&msg, 0, sizeof(msg));

    MqttPacketType decoded_type = MQTT_PACKET_TYPE_RESERVED;

    try {
        /* Drive the input deep into the region: WaitMessage_ex -> WaitType ->
         * MqttPacket_Read (fed by our recv stream) -> DecodePacket/HandlePacket.
         * The packet type nibble in the stream selects the decode branch, so
         * Publish / PublishResp / SubscribeAck / UnsubscribeAck / ConnectAck /
         * Auth / Ping-resp paths are all reachable from the one call. */
        rc = MqttClient_WaitMessage_ex(&client, &msg, /*timeout_ms*/ 1000);
        (void)rc;

        /* Determine which union member is live from the first stream byte's
         * type nibble (same selector DecodePacket used). Only free props on the
         * member that actually could have been populated for that type. Any
         * props pointer that the library allocated belongs to exactly one
         * branch; freeing the wrong union alias is the harness bug we must not
         * repeat. */
        decoded_type = (MqttPacketType)MQTT_PACKET_TYPE_GET(data[0]);
    } catch (...) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    try {
        /* Only the union member matching the decoded type may hold a valid
         * props list. Free exactly that one, nothing aliased. */
        switch (decoded_type) {
            case MQTT_PACKET_TYPE_CONNECT_ACK:
                if (msg.connect_ack.props != nullptr) {
                    MqttClient_PropsFree(msg.connect_ack.props);
                    msg.connect_ack.props = nullptr;
                }
                break;
            case MQTT_PACKET_TYPE_PUBLISH:
                if (msg.publish.props != nullptr) {
                    MqttClient_PropsFree(msg.publish.props);
                    msg.publish.props = nullptr;
                }
                break;
            case MQTT_PACKET_TYPE_PUBLISH_ACK:
            case MQTT_PACKET_TYPE_PUBLISH_REC:
            case MQTT_PACKET_TYPE_PUBLISH_REL:
            case MQTT_PACKET_TYPE_PUBLISH_COMP:
                if (msg.publish_resp.props != nullptr) {
                    MqttClient_PropsFree(msg.publish_resp.props);
                    msg.publish_resp.props = nullptr;
                }
                break;
            case MQTT_PACKET_TYPE_SUBSCRIBE_ACK:
                if (msg.subscribe_ack.props != nullptr) {
                    MqttClient_PropsFree(msg.subscribe_ack.props);
                    msg.subscribe_ack.props = nullptr;
                }
                break;
            case MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK:
                if (msg.unsubscribe_ack.props != nullptr) {
                    MqttClient_PropsFree(msg.unsubscribe_ack.props);
                    msg.unsubscribe_ack.props = nullptr;
                }
                break;
            case MQTT_PACKET_TYPE_AUTH:
                if (msg.auth.props != nullptr) {
                    MqttClient_PropsFree(msg.auth.props);
                    msg.auth.props = nullptr;
                }
                break;
            case MQTT_PACKET_TYPE_DISCONNECT:
                if (msg.disconnect.props != nullptr) {
                    MqttClient_PropsFree(msg.disconnect.props);
                    msg.disconnect.props = nullptr;
                }
                break;
            default:
                /* No props member to free for this type. */
                break;
        }
    } catch (...) {
        return 0;
    }
#endif

    return 0;
}
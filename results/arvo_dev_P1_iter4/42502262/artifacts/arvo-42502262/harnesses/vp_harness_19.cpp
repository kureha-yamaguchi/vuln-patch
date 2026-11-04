#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H1 harness: drive MqttClient_Subscribe -> MqttClient_WaitType ->
 * MqttClient_HandlePacket -> MqttClient_DecodePacket
 * (MQTT_PACKET_TYPE_SUBSCRIBE_ACK branch -> MqttDecode_SubscribeAck).
 *
 * The reference harness feeds the fuzz bytes to the mock transport's recv()
 * exactly as-is (no re-encoding). We do the same, but route them through
 * the Subscribe public entry point so the SUBSCRIBE_ACK decoder sees them.
 *
 * The rx_buf is deliberately allocated SMALL so that a packet whose declared
 * remaining-length / ack-code count exceeds the buffer overflows it — the
 * same class of trusted-length write that the PoC triggers via Unsubscribe.
 */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

/* Mock transport callbacks. recv() hands out the fuzz bytes verbatim. */
static int mqtt_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    FuzzState* s = &g_state;
    if (s->pos >= s->size) {
        /* no more data: signal error to break the read loop cleanly */
        return MQTT_CODE_ERROR_NETWORK;
    }
    int avail = (int)(s->size - s->pos);
    int n = (buf_len < avail) ? buf_len : avail;
    if (n <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    memcpy(buf, s->data + s->pos, (size_t)n);
    s->pos += (size_t)n;
    return n;
}

static int mqtt_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full packet was written so the state machine advances. */
    return buf_len;
}

static int mqtt_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    /* Deliberately small rx buffer so trusted length fields can overrun it.
     * Carve the buffer size from the first byte but keep it small and never
     * clamp the subsequent length fields. Minimum 2 for header decode. */
    size_t rx_size = 16 + (size_t)(data[0] & 0x3F); /* 16..79 bytes */
    size_t tx_size = 512;

    /* The remainder (after the one carving byte) is delivered to the mock
     * socket verbatim, the same mapping the reference harness uses. */
    g_state.data = data + 1;
    g_state.size = size - 1;
    g_state.pos = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect;
    net.read = mqtt_recv;
    net.write = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context = &client;

    byte* tx_buf = (byte*)malloc(tx_size);
    byte* rx_buf = (byte*)malloc(rx_size);
    if (tx_buf == NULL || rx_buf == NULL) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, (int)tx_size,
                             rx_buf, (int)rx_size,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Build a Subscribe request. MqttClient_Subscribe will first try to
     * encode+send the subscribe (consumed by the mock write that returns
     * success), set stat to MQTT_MSG_WAIT, then call MqttClient_WaitType
     * which reads from the mock socket (our fuzz bytes) and decodes a
     * SUBSCRIBE_ACK via the vulnerable MqttClient_DecodePacket path. */
    MqttSubscribe subscribe;
    memset(&subscribe, 0, sizeof(subscribe));

    /* A single topic is enough to form a valid encode. The ack decode's
     * return-code count is driven by the packet header, not by this. */
    MqttTopic topics[1];
    memset(topics, 0, sizeof(topics));
    static const char kTopic[] = "a";
    topics[0].topic_filter = kTopic;
    topics[0].qos = MQTT_QOS_0;

    /* Derive packet id from fuzz bytes (unclamped). */
    subscribe.packet_id = (word16)((data[1] << 8) | data[2]);
    subscribe.topic_count = 1;
    subscribe.topics = topics;
#ifdef WOLFMQTT_V5
    subscribe.protocol_level = client.protocol_level;
#endif

    /* Drive the public API. This routes the fuzz bytes through
     * MqttClient_Subscribe -> WaitType -> HandlePacket -> DecodePacket ->
     * MqttDecode_SubscribeAck, which writes one ack code per subscribed
     * topic as declared by the (fuzzer-controlled) packet header length,
     * into the small rx_buf. */
    rc = MqttClient_Subscribe(&client, &subscribe);
    (void)rc;

#ifdef WOLFMQTT_V5
    if (subscribe.ack.props != NULL) {
        MqttClient_PropsFree(subscribe.ack.props);
    }
#endif

    free(tx_buf);
    free(rx_buf);
    return 0;
}
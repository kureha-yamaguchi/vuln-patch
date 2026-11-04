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
#include <string>

/* H4: drive MqttClient_Unsubscribe -> WaitType -> HandlePacket (PUBLISH case).
 * Keep the reference harness byte-to-API mapping: the fuzzed bytes are consumed
 * by the recv() network callback exactly as the reference harness feeds them.
 * New route: instead of generically dispatching ops, we always run an
 * Unsubscribe (the PoC's own site) but let the transport return a PUBLISH
 * packet while the UNSUBSCRIBE_ACK is awaited, exercising HandlePacket's
 * PUBLISH branch (MqttClient_Publish_ReadPayload / MqttEncode_PublishResp on
 * the small ack object) -- a distinct innermost frame path than the pure
 * DecodePacket crash. */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t off;
};

/* recv: hand the library the fuzzed network bytes, byte-for-byte, no re-encode */
static int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzState* st = static_cast<FuzzState*>(context);
    if (st == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (st->off >= st->size) {
        /* no more bytes: signal network error to unwind */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = st->size - st->off;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, st->data + st->off, n);
    st->off += n;
    return (int)n;
}

static int mqtt_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* pretend the whole packet was written */
    return buf_len;
}

static int mqtt_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 8) {
        return 0;
    }

    /* Buffers for the client. Keep them modest and heap-allocated so ASan
     * can see any overflow into neighbouring allocations. */
    const int TX_SZ = 1024;
    const int RX_SZ = 1024;
    byte* tx_buf = (byte*)malloc(TX_SZ);
    byte* rx_buf = (byte*)malloc(RX_SZ);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, TX_SZ);
    memset(rx_buf, 0, RX_SZ);

    FuzzState st;
    st.data = data;
    st.size = size;
    st.off  = 0;

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect    = mqtt_connect;
    net.read       = mqtt_recv;
    net.write      = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context    = &st;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, /*msgCb*/ nullptr,
                             tx_buf, TX_SZ, rx_buf, RX_SZ,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    /* Choose protocol level from a fuzzed byte so both v3.1.1 and v5 field
     * writes in DecodePacket are reachable. Give libFuzzer the whole range;
     * MQTT_CONNECT_PROTOCOL_LEVEL_* values are 4 (3.1.1) and 5 (v5). */
#ifdef WOLFMQTT_V5
    client.protocol_level = (byte)((data[0] & 0x1) ? 5 : 4);
#endif

    /* H4 ROUTE: unsubscribe is the driving public entry. We build the
     * MqttUnsubscribe container in the harness exactly as the real caller
     * would, then let the transport (recv) feed the fuzzed bytes back as the
     * "server" response. WaitType decodes the fixed-header type nibble from
     * those bytes; if it is a PUBLISH (0x3), HandlePacket takes the PUBLISH
     * branch and operates on the small &unsubscribe->ack object as if it were
     * a MqttPublish -- the type-confusion sibling of the PoC. */

    /* Carve a small topic list from the fuzz bytes so the encode path runs. */
    std::string topicStr;
    {
        size_t tlen = (size_t)data[1] % 16; /* keep small */
        for (size_t i = 0; i < tlen && (2 + i) < size; i++) {
            char c = (char)data[2 + i];
            if (c == '\0') c = 'a';
            topicStr.push_back(c);
        }
        if (topicStr.empty()) topicStr = "t";
    }

    MqttTopic topic;
    memset(&topic, 0, sizeof(topic));
    topic.topic_filter = topicStr.c_str();
    topic.qos = (MqttQoS)(data[0] % 3);

    MqttUnsubscribe unsubscribe;
    memset(&unsubscribe, 0, sizeof(unsubscribe));
    unsubscribe.packet_id  = (word16)((data[2] << 8) | data[3 % size]);
    unsubscribe.topic_count = 1;
    unsubscribe.topics      = &topic;

    /* The encode of unsubscribe writes to tx_buf; mqtt_write accepts it all,
     * so the op transitions to MQTT_MSG_WAIT and then WaitType reads from the
     * fuzzed transport -- which is where the PoC bytes get parsed as the
     * incoming packet (same mapping the reference harness uses for recv). */
    rc = MqttClient_Unsubscribe(&client, &unsubscribe);
    (void)rc;

    /* EXPLORE: if bytes remain, drive a second op through WaitType using the
     * leftover transport bytes, so re-entrant / stale-state paths are hit too.
     * Use Subscribe (a sibling entry not yet exercised) as a second route in:
     * its &subscribe->ack is likewise undersized vs a decoded PUBLISH. */
    if (st.off < st.size) {
        MqttTopic stopic;
        memset(&stopic, 0, sizeof(stopic));
        stopic.topic_filter = topicStr.c_str();
        stopic.qos = (MqttQoS)(data[0] % 3);

        MqttSubscribe subscribe;
        memset(&subscribe, 0, sizeof(subscribe));
        subscribe.packet_id   = (word16)((data[4 % size] << 8) | data[5 % size]);
        subscribe.topic_count = 1;
        subscribe.topics      = &stopic;

        rc = MqttClient_Subscribe(&client, &subscribe);
        (void)rc;
    }

#ifdef WOLFMQTT_V5
    if (unsubscribe.ack.props != nullptr) {
        MqttClient_PropsFree(unsubscribe.ack.props);
    }
#endif

    free(tx_buf);
    free(rx_buf);
    return 0;
}
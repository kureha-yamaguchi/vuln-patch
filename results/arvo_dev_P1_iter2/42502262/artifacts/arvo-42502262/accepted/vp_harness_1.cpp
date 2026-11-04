#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* State the recv callback draws from. We feed the raw fuzz bytes
 * to the client exactly as the "network" would deliver them, so the
 * recorded PoC maps byte-for-byte onto the packet bytes consumed by
 * MqttPacket_Read -> MqttClient_DecodePacket. */
namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzState* st = static_cast<FuzzState*>(context);
    if (st == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (st->pos >= st->size) {
        /* nothing left to deliver */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t avail = st->size - st->pos;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, st->data + st->pos, n);
    st->pos += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written so the send side never blocks. */
    return buf_len;
}

int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    FuzzState st;
    st.data = data;
    st.size = size;
    st.pos  = 0;

    /* Deliberately small rx_buf: this mirrors the undersized allocation in
     * the original crash (fuzzer.cpp:276). MqttClient_DecodePacket trusts
     * the packet's own declared remaining length against buf_len and may
     * write past the end of this buffer while decoding the ack. */
    const int rx_buf_len = 32;
    const int tx_buf_len = 256;

    byte* rx_buf = (byte*)malloc(rx_buf_len);
    byte* tx_buf = (byte*)malloc(tx_buf_len);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, rx_buf_len);
    memset(tx_buf, 0, tx_buf_len);

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &st;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, tx_buf_len,
                             rx_buf, rx_buf_len,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    /* ANCHOR PATH: Unsubscribe.
     * MqttClient_Unsubscribe encodes & "sends" the unsubscribe (write stub
     * accepts it), then calls MqttClient_WaitType -> MqttPacket_Read, which
     * pulls the fuzzed bytes through our recv callback and passes them into
     * MqttClient_DecodePacket. That is the crash frame. */
    {
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        /* Build a single topic filter for a valid encode. */
        static const char topic_filter[] = "a/b";
        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = topic_filter;
        topic.qos = MQTT_QOS_0;

        unsub.packet_id = 1;
        unsub.topic_count = 1;
        unsub.topics = &topic;
        unsub.stat = MQTT_MSG_BEGIN;

        (void)MqttClient_Unsubscribe(&client, &unsub);
    }

    /* EXPLORE: re-feed the same fuzzed stream through a sibling wait path
     * that also funnels into MqttClient_DecodePacket via a different
     * packet-type switch arm (Subscribe ack / Ping), exercising a route the
     * fix may not have hardened. Reset the stream position so the decode
     * logic sees the same bytes from the top. */
    st.pos = 0;
    {
        MqttSubscribe sub;
        memset(&sub, 0, sizeof(sub));

        static const char topic_filter2[] = "c/d";
        MqttTopic topic2;
        memset(&topic2, 0, sizeof(topic2));
        topic2.topic_filter = topic_filter2;
        topic2.qos = MQTT_QOS_1;

        sub.packet_id = 2;
        sub.topic_count = 1;
        sub.topics = &topic2;
        sub.stat = MQTT_MSG_BEGIN;

        (void)MqttClient_Subscribe(&client, &sub);
    }

    st.pos = 0;
    {
        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        ping.stat = MQTT_MSG_BEGIN;
        (void)MqttClient_Ping_ex(&client, &ping);
    }

    /* Teardown: mirror reference harness cleanup. */
    (void)MqttClient_DeInit(&client);

    free(rx_buf);
    free(tx_buf);

    return 0;
}
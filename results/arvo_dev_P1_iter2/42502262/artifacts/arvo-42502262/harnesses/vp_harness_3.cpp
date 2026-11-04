#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* State that the recv callback feeds from. Holds the raw fuzz bytes and a
 * cursor; recv() hands out the fuzz input verbatim, exactly as the reference
 * harness's mqtt_recv does (no re-encoding, no length prefix). */
namespace {

struct FuzzIO {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FuzzIO g_io;

int cb_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int cb_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = g_io.size - g_io.pos;
    if (remain == 0) {
        /* No more data: signal error so the read loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) {
        n = remain;
    }
    memcpy(buf, g_io.data + g_io.pos, n);
    g_io.pos += n;
    return (int)n;
}

int cb_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend all bytes were written so encode paths succeed and we fall
     * through to the WaitType/DecodePacket region that holds the bug. */
    return buf_len;
}

int cb_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    /* Carve a couple of control bytes off the front to vary buffer sizing and
     * the response-reading path; keep the rest as the on-the-wire payload that
     * the recv callback (and thus MqttPacket_Read -> MqttClient_DecodePacket)
     * consumes verbatim. The remainder mapping is what keeps the recorded PoC
     * valid as a seed. */
    const uint8_t ctrl0 = data[0];
    const uint8_t ctrl1 = data[1];

    /* Deliberately use a SMALL rx buffer. The root cause is that
     * MqttClient_DecodePacket writes decoded fields into client->rx_buf whose
     * size is whatever the harness allocated; a mismatch between the claimed
     * remaining length in the stream and the real buffer size overflows it.
     * Varying the buffer size widens the set of sibling overflows reachable. */
    const int rx_size = 16 + (ctrl0 & 0x7F);   /* 16..143 */
    const int tx_size = 16 + (ctrl1 & 0x7F);

    uint8_t* rx_buf = (uint8_t*)malloc((size_t)rx_size);
    uint8_t* tx_buf = (uint8_t*)malloc((size_t)tx_size);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = cb_connect;
    net.read = cb_recv;
    net.write = cb_write;
    net.disconnect = cb_disconnect;
    net.context = nullptr;

    int rc = MqttClient_Init(&client, &net, nullptr,
                             tx_buf, tx_size,
                             rx_buf, rx_size,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    /* Point the recv feed at the remainder of the fuzz input. */
    g_io.data = data + 2;
    g_io.size = size - 2;
    g_io.pos  = 0;

    /* NEW ROUTE: drive the publish response/ack wait path.
     * MqttClient_Publish_ex -> MqttClient_WaitType -> MqttClient_HandlePacket
     * -> MqttClient_DecodePacket reaches the same decode region as the
     * recorded Unsubscribe crash, but through a different public entry point
     * no accepted harness exercises. For QoS>0 the publish forces a wait for
     * an ack packet that the fuzzer-controlled stream supplies, so the attacker
     * fully controls the bytes decoded into client->rx_buf. */
    MqttPublish publish;
    memset(&publish, 0, sizeof(publish));
    publish.stat = MQTT_MSG_BEGIN;
    publish.retain = (ctrl0 & 0x80) ? 1 : 0;
    publish.duplicate = (ctrl1 & 0x80) ? 1 : 0;
    /* QoS 1 so that a PUBACK response wait is required -> decode of the
     * attacker-supplied response packet. */
    publish.qos = MQTT_QOS_1;
    publish.packet_id = (word16)((data[2] << 8) | data[3]);

    /* A minimal valid topic/payload so the encode step produces a packet and
     * we proceed into the WaitType region rather than bailing on encode. */
    static const char topic_name[] = "a";
    publish.topic_name = topic_name;
    publish.topic_name_len = (word16)strlen(topic_name);

    /* Point the payload at part of the fuzz input (bounded) so encode has
     * something to serialise; never dereferenced beyond total_len. */
    if (size > 6) {
        publish.buffer = (byte*)(data + 4);
        publish.total_len = (word32)(size - 4 > 8 ? 8 : (size - 4));
    } else {
        publish.buffer = nullptr;
        publish.total_len = 0;
    }

    /* First drive the new route to completion (on a fixed build this runs
     * fully). On the vulnerable build the decode of the fuzzer-supplied ack
     * packet overflows client->rx_buf inside MqttClient_DecodePacket, which is
     * the same root cause the Unsubscribe PoC hit, reached here instead. */
    (void)MqttClient_Publish_ex(&client, &publish, nullptr);

    /* EXPLORE further: if bytes remain, also take the Unsubscribe anchor route
     * (the original crash frame) so the recorded PoC remains a valid seed and
     * the fuzzer can drive either path. Reset the feed cursor first. */
    g_io.pos = 0;

    MqttUnsubscribe unsub;
    memset(&unsub, 0, sizeof(unsub));
    unsub.stat = MQTT_MSG_BEGIN;
    unsub.packet_id = (word16)((data[2] << 8) | data[3]);

    MqttTopic topics[1];
    memset(topics, 0, sizeof(topics));
    topics[0].topic_filter = topic_name;
    topics[0].qos = MQTT_QOS_0;
    unsub.topic_count = 1;
    unsub.topics = topics;

    (void)MqttClient_Unsubscribe(&client, &unsub);

    MqttClient_DeInit(&client);
    free(rx_buf);
    free(tx_buf);
    return 0;
}
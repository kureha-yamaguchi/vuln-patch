#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* Replicate the reference harness's byte-to-API mapping:
 * the fuzz bytes drive a fuzzing::datasource::Datasource; the remaining
 * bytes become the socket recv stream that MqttPacket_Read consumes and
 * MqttClient_DecodePacket parses. We keep that exact consumption so the
 * recorded PoC still lands as a valid UNSUBSCRIBE_ACK, and we ADD a route:
 * drive the same recv stream through MqttClient_Subscribe first (the
 * SUBSCRIBE_ACK decode branch / sibling of the crash), then the anchored
 * MqttClient_Unsubscribe. */

#define MAX_TOPICS 50

namespace {

struct FuzzCtx {
    const uint8_t* recv_data;
    size_t recv_size;
    size_t recv_pos;
};

static int cb_connect(void* context, const char* host, word16 port,
                      int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int cb_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzCtx* c = static_cast<FuzzCtx*>(context);
    if (buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (c->recv_pos >= c->recv_size) {
        /* nothing left to deliver */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = c->recv_size - c->recv_pos;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, c->recv_data + c->recv_pos, n);
    c->recv_pos += n;
    return (int)n;
}

static int cb_write(void* context, const byte* buf, int buf_len,
                    int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend the whole packet was written */
    return buf_len;
}

static int cb_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    /* Mirror the reference harness: a datasource consumes a prefix to shape
     * the generated objects (topic strings / counts), the remainder is the
     * recv stream. We feed the WHOLE (data,size) into the datasource so the
     * PoC's byte split is preserved; the datasource's leftover is exactly
     * what the reference harness hands to recv(). */

    static const size_t kBufSize = 1024;
    static uint8_t* tx_buf = nullptr;
    static uint8_t* rx_buf = nullptr;
    if (tx_buf == nullptr) {
        tx_buf = (uint8_t*)malloc(kBufSize);
        rx_buf = (uint8_t*)malloc(kBufSize);
        if (tx_buf == nullptr || rx_buf == nullptr) {
            return 0;
        }
    }

    try {
        fuzzing::datasource::Datasource ds(data, size);

        /* Build topic strings exactly as the reference harness does for the
         * unsubscribe object, consuming the datasource prefix. */
        std::vector<std::string> topicStrings;
        std::vector<MqttTopic> topics;

        uint16_t numTopics = 0;
        try {
            numTopics = ds.Get<uint16_t>() % (MAX_TOPICS + 1);
        } catch (...) {
            numTopics = 0;
        }

        for (uint16_t i = 0; i < numTopics; i++) {
            try {
                topicStrings.push_back(ds.Get<std::string>());
            } catch (...) {
                break;
            }
        }

        for (size_t i = 0; i < topicStrings.size(); i++) {
            MqttTopic t;
            memset(&t, 0, sizeof(t));
            t.topic_filter = topicStrings[i].c_str();
            t.qos = MQTT_QOS_0;
            topics.push_back(t);
        }
        if (topics.empty()) {
            MqttTopic t;
            memset(&t, 0, sizeof(t));
            t.topic_filter = "a";
            t.qos = MQTT_QOS_0;
            topics.push_back(t);
            topicStrings.push_back("a");
        }

        /* The datasource's remaining bytes are the recv stream, same as the
         * reference harness. Pull them out. */
        std::vector<uint8_t> recvBytes;
        try {
            auto remaining = ds.GetData(0);
            recvBytes.assign(remaining.begin(), remaining.end());
        } catch (...) {
            /* If GetData isn't available/throws, fall back to full input so
             * the PoC bytes still reach the decoder. */
            recvBytes.assign(data, data + size);
        }
        if (recvBytes.empty()) {
            recvBytes.assign(data, data + size);
        }

        FuzzCtx ctx;
        ctx.recv_data = recvBytes.data();
        ctx.recv_size = recvBytes.size();
        ctx.recv_pos = 0;

        MqttNet net;
        memset(&net, 0, sizeof(net));
        net.connect = cb_connect;
        net.read = cb_recv;
        net.write = cb_write;
        net.disconnect = cb_disconnect;
        net.context = &ctx;

        MqttClient client;
        memset(&client, 0, sizeof(client));

        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx_buf, (int)kBufSize,
                                 rx_buf, (int)kBufSize,
                                 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            return 0;
        }

        client.cmd_timeout_ms = 1000;

        /* ---- NEW ROUTE: drive the same recv stream through
         * MqttClient_Subscribe first. This exercises the SUBSCRIBE_ACK decode
         * branch in MqttClient_DecodePacket (a sibling of the unsubscribe
         * path) via a public entry point no accepted harness drives this way,
         * reaching MqttDecode_SubscribeAck before the anchored unsubscribe. */
        {
            MqttSubscribe sub;
            memset(&sub, 0, sizeof(sub));
            sub.packet_id = 1;
            sub.topic_count = (word16)topics.size();
            sub.topics = topics.data();
            sub.stat = MQTT_MSG_BEGIN;
            ctx.recv_pos = 0;
            (void)MqttClient_Subscribe(&client, &sub);
        #ifdef WOLFMQTT_V5
            if (sub.ack.props != NULL) {
                MqttClient_PropsFree(sub.ack.props);
            }
        #endif
        }

        /* ---- ANCHOR: the original crash route. Reset the recv stream so the
         * UNSUBSCRIBE_ACK decode sees the PoC bytes from the start, exactly
         * as the reference harness's unsubscribe() does. */
        {
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));
            unsub.packet_id = 1;
            unsub.topic_count = (word16)topics.size();
            unsub.topics = topics.data();
            unsub.stat = MQTT_MSG_BEGIN;
            ctx.recv_pos = 0;
            (void)MqttClient_Unsubscribe(&client, &unsub);
        #ifdef WOLFMQTT_V5
            if (unsub.ack.props != NULL) {
                MqttClient_PropsFree(unsub.ack.props);
            }
        #endif
        }

        (void)MqttClient_DeInit(&client);
    } catch (...) {
        return 0;
    }

    return 0;
}
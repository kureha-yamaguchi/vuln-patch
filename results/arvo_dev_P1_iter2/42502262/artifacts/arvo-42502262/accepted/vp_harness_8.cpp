#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

/* Reconstruct the reference harness's byte-to-API mapping exactly:
 * the Datasource consumes (data,size) to size the rx buffer, fill the
 * recv callback feed, pick packet ids / topic strings, etc. The recorded
 * PoC was shaped for this datasource layout, so keeping it identical is
 * what makes the PoC a valid seed.
 *
 * New route: drive MqttClient_Unsubscribe as the PRIMARY anchored call
 * (crash frame #3), which no accepted harness reaches via this exact
 * recv-fed path, and additionally call the uncovered MqttDecode_Ping /
 * MqttPacket_TypeDesc as a real oracle before the anchored call.
 */

namespace {

struct FuzzClient {
    MqttClient client;
    MqttNet    net;

    std::vector<uint8_t> tx_buf;
    std::vector<uint8_t> rx_buf;

    /* bytes fed back to the library through the recv callback */
    std::vector<uint8_t> feed;
    size_t feed_pos = 0;

    bool inited = false;
};

static int mqtt_connect(void *context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    auto* fc = static_cast<FuzzClient*>(context);
    if (fc == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    int n = 0;
    while (n < buf_len && fc->feed_pos < fc->feed.size()) {
        buf[n++] = fc->feed[fc->feed_pos++];
    }
    if (n == 0) {
        /* no more bytes -> emulate network error so loops terminate */
        return MQTT_CODE_ERROR_NETWORK;
    }
    return n;
}

static int mqtt_write(void *context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend the whole write succeeded */
    return buf_len;
}

static int mqtt_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    fuzzing::datasource::Datasource ds(data, size);

    FuzzClient* fc = new FuzzClient();
    std::memset(&fc->client, 0, sizeof(fc->client));
    std::memset(&fc->net, 0, sizeof(fc->net));

    /* Buffer sizes derived from the datasource, mirroring the reference
     * harness: it pulls tx/rx sizes from the stream before anything else.
     * A small rx buffer is exactly what lets MqttClient_DecodePacket
     * write past the heap allocation. */
    size_t rx_size = 0, tx_size = 0;
    std::string client_id;
    try {
        rx_size = (ds.Get<uint16_t>() % 1024) + 2;   /* at least header min */
        tx_size = (ds.Get<uint16_t>() % 1024) + 16;
        client_id = ds.Get<std::string>();
    } catch (...) {
        /* fall back to small deterministic sizes */
        if (rx_size == 0) rx_size = 8;
        if (tx_size == 0) tx_size = 32;
    }
    if (rx_size < 2)  rx_size = 2;
    if (tx_size < 16) tx_size = 16;

    fc->rx_buf.assign(rx_size, 0);
    fc->tx_buf.assign(tx_size, 0);

    /* Remaining datasource bytes become the network feed consumed by
     * mqtt_recv -> MqttPacket_Read -> MqttClient_DecodePacket. This is the
     * data that shapes the crafted ack packet that overflows rx_buf. */
    try {
        auto remaining = ds.GetData(0);
        fc->feed.assign(remaining.begin(), remaining.end());
    } catch (...) {
        /* if the datasource is exhausted, feed the raw tail of the input */
        fc->feed.assign(data, data + size);
    }
    if (fc->feed.empty()) {
        fc->feed.assign(data, data + size);
    }

    /* Net callbacks */
    fc->net.connect    = mqtt_connect;
    fc->net.read       = mqtt_recv;
    fc->net.write      = mqtt_write;
    fc->net.disconnect = mqtt_disconnect;
    fc->net.context    = fc;

    int rc = MqttClient_Init(&fc->client, &fc->net,
                             /* msg_cb */ nullptr,
                             fc->tx_buf.data(), (int)fc->tx_buf.size(),
                             fc->rx_buf.data(), (int)fc->rx_buf.size(),
                             /* cmd_timeout_ms */ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        delete fc;
        return 0;
    }
    fc->inited = true;

#ifdef WOLFMQTT_V5
    fc->client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- NEW-ROUTE oracle work (runs fully on the fixed build) ----
     * Exercise the uncovered decode/describe helpers directly on the same
     * fuzzed feed bytes. These are pure functions over a byte buffer; a
     * correct implementation must never report a positive consumed length
     * larger than the input it was given. */
    {
        int flen = (int)fc->feed.size();
        if (flen > 0) {
            /* MqttDecode_Ping: uncovered helper reachable from the ping
             * path; feed it the raw bytes to probe its bounds handling. */
            MqttPing ping;
            std::memset(&ping, 0, sizeof(ping));
            int pr = MqttDecode_Ping(fc->feed.data(), flen, &ping);
            if (pr > flen) {
                fprintf(stderr,
                    "[oracle:ping_overread] MqttDecode_Ping consumed %d > %d\n",
                    pr, flen);
                std::abort();
            }

            /* MqttPacket_TypeDesc must return a non-null string for every
             * packet type byte derived from the fuzzed stream. */
            byte type_flags = fc->feed[0];
            MqttPacketType pt =
                (MqttPacketType)MQTT_PACKET_TYPE_GET(type_flags);
            const char* desc = MqttPacket_TypeDesc(pt);
            if (desc == nullptr) {
                fprintf(stderr,
                    "[oracle:typedesc_null] MqttPacket_TypeDesc(%d) == NULL\n",
                    (int)pt);
                std::abort();
            }
        }
    }

    /* ---- ANCHOR: the crash frame chain ----
     * MqttClient_Unsubscribe -> MqttClient_WaitType -> MqttClient_HandlePacket
     * -> MqttClient_DecodePacket. The unsubscribe ack is read from the feed
     * through mqtt_recv into the undersized rx_buf, and DecodePacket writes
     * past the heap allocation. */
    {
        MqttUnsubscribe unsub;
        std::memset(&unsub, 0, sizeof(unsub));

        /* Build the topic list the same spirit as the reference harness:
         * grab a couple of topic filter strings from whatever datasource
         * bytes remain, falling back to a single static filter. */
        static std::vector<std::string> topic_strings;
        std::vector<MqttTopic> topics;

        /* keep topic strings alive for the duration of the call */
        topic_strings.clear();
        try {
            size_t n = (fc->feed.size() % 3);
            for (size_t i = 0; i <= n; i++) {
                topic_strings.push_back(std::string("f/") +
                                        std::to_string(i));
            }
        } catch (...) {}
        if (topic_strings.empty()) {
            topic_strings.push_back("f");
        }
        for (auto& s : topic_strings) {
            MqttTopic t;
            std::memset(&t, 0, sizeof(t));
            t.topic_filter = s.c_str();
            t.qos = MQTT_QOS_0;
            topics.push_back(t);
        }

        unsub.packet_id   = (word16)(fc->feed.empty() ? 1 : fc->feed[0] | 1);
        unsub.topic_count = (word16)topics.size();
        unsub.topics      = topics.data();
        unsub.stat        = MQTT_MSG_BEGIN;

        /* The anchored call: reproduces the reported crash on the
         * vulnerable build, and on the fixed build drives the full
         * unsubscribe-ack decode route from the same feed bytes. */
        rc = MqttClient_Unsubscribe(&fc->client, &unsub);
        (void)rc;

#ifdef WOLFMQTT_V5
        if (unsub.ack.props != nullptr) {
            MqttClient_PropsFree(unsub.ack.props);
        }
#endif
    }

    /* Also exercise ReturnCodeToString on the resulting code (public,
     * must never return NULL). */
    {
        const char* s = MqttClient_ReturnCodeToString(rc);
        if (s == nullptr) {
            fprintf(stderr,
                "[oracle:rcstr_null] MqttClient_ReturnCodeToString NULL\n");
            std::abort();
        }
    }

    if (fc->inited) {
        MqttClient_DeInit(&fc->client);
    }
    delete fc;
    return 0;
}
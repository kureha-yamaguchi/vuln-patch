#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fuzzer/FuzzedDataProvider.h>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------------------------------------------------------------------ *
 * Network stub: feeds the fuzzed bytes into the client as the "wire".
 * The whole point is that MqttPacket_Read captures a length from the
 * stream (remaining-length header) that MqttClient_DecodePacket then
 * trusts when writing back into rx_buf -- the root cause of the
 * heap-buffer-overflow WRITE in the crash report.
 * ------------------------------------------------------------------ */

struct FuzzNet {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

static int fnet_connect(void* ctx, const char* host, word16 port, int to) {
    (void)ctx; (void)host; (void)port; (void)to;
    return MQTT_CODE_SUCCESS;
}

static int fnet_recv(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzNet* n = static_cast<FuzzNet*>(ctx);
    if (n == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (n->pos >= n->len) {
        /* No more data: signal a terminal error so the client stops
         * looping rather than spinning on CODE_CONTINUE forever. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = n->len - n->pos;
    size_t want  = (size_t)buf_len;
    size_t take  = (want < avail) ? want : avail;
    memcpy(buf, n->buf + n->pos, take);
    n->pos += take;
    return (int)take;
}

static int fnet_write(void* ctx, const byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)buf; (void)timeout_ms;
    /* Pretend everything was written so send-paths don't short-circuit. */
    return buf_len;
}

static int fnet_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* ------------------------------------------------------------------ *
 * Harness
 * ------------------------------------------------------------------ */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    FuzzedDataProvider fdp(data, size);

    /* A selector byte to pick which public route-in we drive the SAME
     * parsed wire-state through. All of these lead to
     * MqttClient_WaitType -> MqttClient_HandlePacket ->
     * MqttClient_DecodePacket, the crashing region. */
    const uint8_t mode = fdp.ConsumeIntegral<uint8_t>();

    /* Protocol level (v4 vs v5 paths differ in how props/lengths are
     * decoded, which is squarely part of the root cause surface). */
    const uint8_t plvl = fdp.ConsumeIntegralInRange<uint8_t>(0, 2);

    /* The rest of the fuzz input is the network stream. This matches
     * the reference harness's "bytes drive the wire" mapping: the PoC
     * bytes are consumed by MqttPacket_Read / MqttClient_DecodePacket
     * verbatim, with no re-encoding. */
    std::vector<uint8_t> wire = fdp.ConsumeRemainingBytes<uint8_t>();
    if (wire.empty()) {
        return 0;
    }

    FuzzNet fnet;
    fnet.buf = wire.data();
    fnet.len = wire.size();
    fnet.pos = 0;

    /* ---- allocate client + buffers (mirror reference harness) ---- */
    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fnet_connect;
    net.read       = fnet_recv;
    net.write      = fnet_write;
    net.disconnect = fnet_disconnect;
    net.context    = &fnet;

    /* Deliberately pick a modest rx buffer: the crash is about the
     * decoder writing past the buffer it was handed, so we want a
     * realistic (not oversized) rx_buf whose boundary can be exceeded
     * when client->packet.buf_len (captured from the stream) is honored
     * by MqttClient_DecodePacket. */
    const int tx_size = 1024;
    const int rx_size = 1024;
    byte* tx_buf = static_cast<byte*>(malloc(tx_size));
    byte* rx_buf = static_cast<byte*>(malloc(rx_size));
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, tx_size);
    memset(rx_buf, 0, rx_size);

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, tx_size, rx_buf, rx_size,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = (byte)(plvl == 2 ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                             : MQTT_CONNECT_PROTOCOL_LEVEL_4);
#else
    (void)plvl;
#endif

    client.ctx = &fnet;

    /* A stable topic filter string for subscribe/unsubscribe paths. */
    const char* topic_filter = "a/b/c";

    switch (mode % 6) {
        case 0: {
            /* ANCHOR: the exact crashing entry point. */
            MqttUnsubscribe unsub;
            MqttTopic topic;
            memset(&unsub, 0, sizeof(unsub));
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = topic_filter;
            topic.qos          = MQTT_QOS_0;
            unsub.packet_id    = 1;
            unsub.topic_count  = 1;
            unsub.topics       = &topic;
            (void)MqttClient_Unsubscribe(&client, &unsub);
            break;
        }
        case 1: {
            /* Sibling: Subscribe funnels through the same WaitType ->
             * HandlePacket -> DecodePacket chain, decoding a
             * SubscribeAck from the same trusted-length stream. */
            MqttSubscribe sub;
            MqttTopic topic;
            memset(&sub, 0, sizeof(sub));
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = topic_filter;
            topic.qos          = MQTT_QOS_1;
            sub.packet_id      = 2;
            sub.topic_count    = 1;
            sub.topics         = &topic;
            (void)MqttClient_Subscribe(&client, &sub);
            break;
        }
        case 2: {
            /* Sibling: Ping -> WaitType -> DecodePacket. */
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            (void)MqttClient_Ping_ex(&client, &ping);
            break;
        }
        case 3: {
            /* Sibling: generic message wait, the most direct read of an
             * arbitrary packet type into DecodePacket (publish, acks,
             * etc.). This exercises MqttClient_HandlePacket's publish
             * branch which also writes a response. */
            MqttObject msg;
            memset(&msg, 0, sizeof(msg));
            (void)MqttClient_WaitMessage_ex(&client, &msg, 1000);
            break;
        }
        case 4: {
            /* Sibling: Publish QoS1/2 waits for an ack through the same
             * decode chain. */
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            pub.packet_id = 3;
            pub.topic_name = topic_filter;
            pub.qos = MQTT_QOS_1;
            pub.buffer = NULL;
            pub.total_len = 0;
            (void)MqttClient_Publish_ex(&client, &pub, NULL);
            break;
        }
        case 5: {
#ifdef WOLFMQTT_V5
            /* Sibling: Auth decode path (v5 only). */
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            auth.reason_code = MQTT_REASON_CONT_AUTH;
            (void)MqttClient_Auth(&client, &auth);
#else
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            (void)MqttClient_Ping_ex(&client, &ping);
#endif
            break;
        }
    }

    /* Teardown */
    (void)MqttClient_DeInit(&client);
    free(tx_buf);
    free(rx_buf);

    return 0;
}
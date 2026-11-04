#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

#include <fuzzer/FuzzedDataProvider.h>

/* ---- simulated network: the fuzzed bytes ARE the recv() stream ---- */
namespace {

struct NetState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static NetState g_net;

int net_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int net_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    if (g_net.pos >= g_net.size) {
        /* no more data: signal a read error so state machines terminate */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_net.size - g_net.pos;
    size_t want = (size_t)buf_len;
    size_t n = want < avail ? want : avail;
    memcpy(buf, g_net.data + g_net.pos, n);
    g_net.pos += n;
    return (int)n;
}

int net_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* accept everything written so send paths succeed */
    return buf_len;
}

int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) return 0;

    FuzzedDataProvider fdp(data, size);

    /* --- carve a few control bytes up front, rest is the recv() stream --- */
    const uint8_t route      = fdp.ConsumeIntegral<uint8_t>();
    const uint8_t qos_sel    = fdp.ConsumeIntegral<uint8_t>();
    const uint16_t packet_id = fdp.ConsumeIntegral<uint16_t>();
    const uint8_t proto_lvl  = fdp.ConsumeIntegralInRange<uint8_t>(3, 5);

    /* Remaining bytes feed the simulated socket (the DecodePacket input). */
    std::string stream = fdp.ConsumeRemainingBytesAsString();
    g_net.data = reinterpret_cast<const uint8_t*>(stream.data());
    g_net.size = stream.size();
    g_net.pos  = 0;

    /* --- set up client + buffers (mirrors reference harness setup) --- */
    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = net_connect;
    net.read       = net_recv;
    net.write      = net_write;
    net.disconnect = net_disconnect;
    net.context    = nullptr;

    /* Allocate tx/rx buffers. The crash is a WRITE overflow of the rx-side
     * decode target; keep buffers modest so overflow conditions surface. */
    const int tx_len = 1024;
    const int rx_len = 1024;
    byte* tx_buf = static_cast<byte*>(malloc(tx_len));
    byte* rx_buf = static_cast<byte*>(malloc(rx_len));
    if (!tx_buf || !rx_buf) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    if (MqttClient_Init(&client, &net, nullptr,
                        tx_buf, tx_len, rx_buf, rx_len,
                        1000 /*cmd_timeout_ms*/) != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = proto_lvl;
#else
    (void)proto_lvl;
#endif

    MqttQoS qos;
    switch (qos_sel % 3) {
        case 0:  qos = MQTT_QOS_0; break;
        case 1:  qos = MQTT_QOS_1; break;
        default: qos = MQTT_QOS_2; break;
    }

    /* A stable topic string for subscribe/unsubscribe/publish. */
    const char* topic_name = "a/b/c";

    /* Drive the SAME parsed recv-stream into one of several entry points,
     * all of which converge on MqttClient_WaitType -> MqttClient_DecodePacket.
     * This explores sibling paths that reach the same faulting frame. */
    switch (route % 6) {
        case 0: {
            /* ANCHOR: the original crash path. */
            MqttUnsubscribe unsub;
            MqttTopic topic;
            memset(&unsub, 0, sizeof(unsub));
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = topic_name;
            topic.qos = qos;
            unsub.packet_id   = packet_id;
            unsub.topic_count = 1;
            unsub.topics      = &topic;
            unsub.stat        = MQTT_MSG_BEGIN;
            (void)MqttClient_Unsubscribe(&client, &unsub);
            break;
        }
        case 1: {
            MqttSubscribe sub;
            MqttTopic topic;
            memset(&sub, 0, sizeof(sub));
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = topic_name;
            topic.qos = qos;
            sub.packet_id   = packet_id;
            sub.topic_count = 1;
            sub.topics      = &topic;
            sub.stat        = MQTT_MSG_BEGIN;
            (void)MqttClient_Subscribe(&client, &sub);
            break;
        }
        case 2: {
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            pub.packet_id    = packet_id;
            pub.topic_name   = topic_name;
            pub.qos          = qos;
            pub.stat         = MQTT_MSG_BEGIN;
            pub.buffer       = nullptr;
            pub.buffer_len   = 0;
            pub.total_len    = 0;
            (void)MqttClient_Publish_ex(&client, &pub, nullptr);
            break;
        }
        case 3: {
            MqttConnect conn;
            memset(&conn, 0, sizeof(conn));
            conn.keep_alive_sec = 10;
            conn.clean_session  = 1;
            conn.client_id      = "cid";
            conn.stat           = MQTT_MSG_BEGIN;
#ifdef WOLFMQTT_V5
            conn.protocol_level = proto_lvl;
#endif
            (void)MqttClient_Connect(&client, &conn);
            break;
        }
        case 4: {
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            ping.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Ping_ex(&client, &ping);
            break;
        }
        default: {
#ifdef WOLFMQTT_V5
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            auth.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Auth(&client, &auth);
#else
            /* Fall back to the anchor path when V5 auth is unavailable. */
            MqttUnsubscribe unsub;
            MqttTopic topic;
            memset(&unsub, 0, sizeof(unsub));
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = topic_name;
            topic.qos = qos;
            unsub.packet_id   = packet_id;
            unsub.topic_count = 1;
            unsub.topics      = &topic;
            unsub.stat        = MQTT_MSG_BEGIN;
            (void)MqttClient_Unsubscribe(&client, &unsub);
#endif
            break;
        }
    }

    /* Re-entrant exercise: feed a second decode through WaitType-style
     * generic wait, in case residual state from the first call matters. */
    if ((route & 0x40) && g_net.pos < g_net.size) {
        MqttUnsubscribe unsub2;
        MqttTopic topic2;
        memset(&unsub2, 0, sizeof(unsub2));
        memset(&topic2, 0, sizeof(topic2));
        topic2.topic_filter = topic_name;
        topic2.qos = qos;
        unsub2.packet_id   = (word16)(packet_id + 1);
        unsub2.topic_count = 1;
        unsub2.topics      = &topic2;
        unsub2.stat        = MQTT_MSG_BEGIN;
        (void)MqttClient_Unsubscribe(&client, &unsub2);
    }

    MqttClient_DeInit(&client);
    free(tx_buf);
    free(rx_buf);
    return 0;
}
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
 * Sibling-bug harness for the wolfMQTT heap-buffer-overflow originally seen in
 * MqttClient_DecodePacket (reached via MqttClient_Unsubscribe ->
 * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket).
 *
 * Root cause: the rx buffer handed to MqttClient_DecodePacket is sized by the
 * caller (in the reference harness, a freshly-sized malloc'd rx_buf per call),
 * but the decode path writes based on the packet's declared remaining length
 * without reconciling it against the actual allocation.  Any public entry that
 * feeds a short-allocated rx_buf into WaitType/HandlePacket/DecodePacket can
 * trip the same assumption.
 *
 * Strategy: keep the reference harness's bytes-to-API mapping (the fuzzed bytes
 * ARE the bytes delivered through the recv callback into client->rx_buf), but
 * drive the SAME parsed state through *several* entry points that each land in
 * WaitType/HandlePacket/DecodePacket -- Unsubscribe (the crash path), plus
 * Subscribe, Ping, Publish, Connect and Auth -- so mutation can discover a
 * sibling fault at a different innermost frame or along a different call order.
 */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_fs;

/* recv callback: feed fuzzed bytes into the client rx buffer. */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = (g_fs.pos <= g_fs.size) ? (g_fs.size - g_fs.pos) : 0;
    if (remain == 0) {
        /* Signal error to avoid infinite spin inside MqttPacket_Read */
        return MQTT_CODE_ERROR_NETWORK;
    }
    int n = (int)((size_t)buf_len < remain ? (size_t)buf_len : remain);
    memcpy(buf, g_fs.data + g_fs.pos, (size_t)n);
    g_fs.pos += (size_t)n;
    return n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* Pretend the whole packet went out. */
    return buf_len;
}

static int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context)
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

    /* First byte selects which public entry point we drive the parsed state
     * through; remaining bytes are the on-wire payload delivered via recv. */
    const uint8_t selector = data[0];
    const uint8_t* payload = data + 1;
    const size_t payload_size = size - 1;

    g_fs.data = payload;
    g_fs.size = payload_size;
    g_fs.pos = 0;

    /* Buffers for the client.  Deliberately sized from the fuzzed payload so
     * the DecodePacket write path can overrun a short allocation -- this is the
     * root-cause condition we are probing. */
    size_t buf_len = 64 + (payload_size % 1024);
    byte* tx_buf = (byte*)malloc(buf_len);
    byte* rx_buf = (byte*)malloc(buf_len);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, buf_len);
    memset(rx_buf, 0, buf_len);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &client;

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf, (int)buf_len,
                             rx_buf, (int)buf_len,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Topic buffers kept alive for the duration of calls that reference them. */
    const char* topic_str = "t";

    switch (selector % 6) {
        case 0: {
            /* The original crash path: Unsubscribe. */
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));
            MqttTopic topics[1];
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = topic_str;
            topics[0].qos = MQTT_QOS_0;
            unsub.packet_id = 1;
            unsub.topic_count = 1;
            unsub.topics = topics;
            (void)MqttClient_Unsubscribe(&client, &unsub);
            break;
        }
        case 1: {
            MqttSubscribe sub;
            memset(&sub, 0, sizeof(sub));
            MqttTopic topics[1];
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = topic_str;
            topics[0].qos = MQTT_QOS_0;
            sub.packet_id = 1;
            sub.topic_count = 1;
            sub.topics = topics;
            (void)MqttClient_Subscribe(&client, &sub);
            break;
        }
        case 2: {
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            pub.topic_name = topic_str;
            pub.packet_id = 1;
            pub.qos = MQTT_QOS_1;
            std::vector<byte> buf(1, 'x');
            pub.buffer = buf.data();
            pub.total_len = (word32)buf.size();
            (void)MqttClient_Publish(&client, &pub);
            break;
        }
        case 3: {
#ifdef WOLFMQTT_V5
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            (void)MqttClient_Ping_ex(&client, &ping);
#else
            (void)MqttClient_Ping(&client);
#endif
            break;
        }
        case 4: {
            MqttConnect conn;
            memset(&conn, 0, sizeof(conn));
            conn.keep_alive_sec = 10;
            conn.client_id = "c";
            (void)MqttClient_Connect(&client, &conn);
            break;
        }
        case 5: {
#ifdef WOLFMQTT_V5
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            (void)MqttClient_Auth(&client, &auth);
#else
            /* Fall back to Unsubscribe when V5 auth is unavailable. */
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));
            MqttTopic topics[1];
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = topic_str;
            topics[0].qos = MQTT_QOS_0;
            unsub.packet_id = 1;
            unsub.topic_count = 1;
            unsub.topics = topics;
            (void)MqttClient_Unsubscribe(&client, &unsub);
#endif
            break;
        }
        default:
            break;
    }

    free(tx_buf);
    free(rx_buf);
    return 0;
}
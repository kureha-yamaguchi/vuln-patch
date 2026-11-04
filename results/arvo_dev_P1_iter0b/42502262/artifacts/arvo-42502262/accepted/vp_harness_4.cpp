#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Context carries the fuzzed "network" bytes that MqttPacket_Read will consume
 * through our mqtt_recv callback. Each recv() hands out a slice of the buffer,
 * simulating a server feeding packet data to the client. */
struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzCtx* ctx = static_cast<FuzzCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (ctx->pos >= ctx->size) {
        /* No more data: signal a network error so reads terminate. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = ctx->size - ctx->pos;
    size_t n = (size_t)buf_len;
    if (n > avail) {
        n = avail;
    }
    memcpy(buf, ctx->data + ctx->pos, n);
    ctx->pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded so the client proceeds to the wait
     * (and hence decode) phase. */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Fixed buffer sizes for the client. The original crash was a heap overflow
 * writing past a buffer allocated by the harness; here the rx/tx buffers are
 * what MqttPacket_Read / MqttClient_DecodePacket operate on. We size them small
 * enough that overly-large declared packet lengths vs actual buffer size can
 * expose the mismatch the crash stemmed from. */
static const int RX_BUF_SIZE = 1024;
static const int TX_BUF_SIZE = 1024;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    /* First byte selects which public entry point we drive into the shared
     * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket
     * region. The remaining bytes become the "network" input that
     * MqttPacket_Read consumes (same bytes-to-API mapping as the reference
     * harness, which feeds the raw fuzz bytes through the recv callback). */
    uint8_t mode = data[0];
    const uint8_t* net_data = data + 1;
    size_t net_size = size - 1;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    FuzzCtx ctx;
    ctx.data = net_data;
    ctx.size = net_size;
    ctx.pos = 0;

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &ctx;

    byte* tx_buf = (byte*)malloc(TX_BUF_SIZE);
    byte* rx_buf = (byte*)malloc(RX_BUF_SIZE);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, TX_BUF_SIZE,
                             rx_buf, RX_BUF_SIZE,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive one of several public entry points. All of them funnel through
     * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket
     * on the recv'd (fuzzed) bytes. This explores sibling paths around the
     * original MqttClient_Unsubscribe crash. */
    switch (mode % 6) {
        case 0: {
            /* Anchor: the original crashing path. */
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));
            unsub.packet_id = 1;
            MqttTopic topics[1];
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = "a";
            unsub.topic_count = 1;
            unsub.topics = topics;
            unsub.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Unsubscribe(&client, &unsub);
            break;
        }
        case 1: {
            MqttSubscribe sub;
            memset(&sub, 0, sizeof(sub));
            sub.packet_id = 1;
            MqttTopic topics[1];
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = "a";
            topics[0].qos = MQTT_QOS_0;
            sub.topic_count = 1;
            sub.topics = topics;
            sub.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Subscribe(&client, &sub);
            break;
        }
        case 2: {
            MqttConnect conn;
            memset(&conn, 0, sizeof(conn));
            conn.keep_alive_sec = 10;
            conn.clean_session = 1;
            conn.client_id = "c";
            conn.stat = MQTT_MSG_BEGIN;
#ifdef WOLFMQTT_V5
            conn.protocol_level = client.protocol_level;
#endif
            (void)MqttClient_Connect(&client, &conn);
            break;
        }
        case 3: {
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            pub.packet_id = 1;
            pub.topic_name = "a";
            pub.qos = MQTT_QOS_1;
            pub.stat = MQTT_MSG_BEGIN;
#ifdef WOLFMQTT_V5
            pub.protocol_level = client.protocol_level;
#endif
            (void)MqttClient_Publish(&client, &pub);
            break;
        }
        case 4: {
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            ping.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Ping_ex(&client, &ping);
            break;
        }
        case 5: {
#ifdef WOLFMQTT_V5
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            auth.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Auth(&client, &auth);
#else
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            ping.stat = MQTT_MSG_BEGIN;
            (void)MqttClient_Ping_ex(&client, &ping);
#endif
            break;
        }
    }

    (void)MqttClient_DeInit(&client);
    free(tx_buf);
    free(rx_buf);
    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Feed the fuzz input into the client's recv path exactly like the reference
 * harness: the PoC bytes are the network byte stream the client reads. We drive
 * them through DIFFERENT public entry points than the accepted harnesses
 * (Connect / Publish / Auth) to reach MqttClient_WaitType ->
 * MqttClient_HandlePacket -> MqttClient_DecodePacket along uncovered routes. */

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FuzzCtx g_ctx;

int fuzz_connect_cb(void* context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = (g_ctx.pos < g_ctx.size) ? (g_ctx.size - g_ctx.pos) : 0;
    if (avail == 0) {
        /* No more data: emulate a closed/errored connection so the client
         * stops looping instead of spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_ctx.data + g_ctx.pos, n);
    g_ctx.pos += n;
    return (int)n;
}

int fuzz_write_cb(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded so encode paths proceed into WaitType. */
    return buf_len;
}

int fuzz_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    /* Use the first byte to pick which uncovered public entry point drives the
     * decode path; the rest of the data IS the network stream (same mapping as
     * the reference harness feeding bytes to recv). */
    uint8_t mode = data[0] % 4u;
    const uint8_t* stream = data + 1;
    size_t stream_size = size - 1;

    g_ctx.data = stream;
    g_ctx.size = stream_size;
    g_ctx.pos = 0;

    /* Allocate the rx/tx buffers; keep rx buffer modest so the DecodePacket
     * caller-buffer assumption is exercised the same way as the PoC
     * (a heap buffer of fixed size that the decode writes into). */
    const int RX_SIZE = MQTT_PACKET_HEADER_MIN_SIZE + 16;
    const int TX_SIZE = 256;

    byte* rx_buf = (byte*)malloc(RX_SIZE);
    byte* tx_buf = (byte*)malloc(TX_SIZE);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, RX_SIZE);
    memset(tx_buf, 0, TX_SIZE);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect_cb;
    net.read = fuzz_recv_cb;
    net.write = fuzz_write_cb;
    net.disconnect = fuzz_disconnect_cb;
    net.context = nullptr;

    int rc = MqttClient_Init(&client, &net, nullptr,
        tx_buf, TX_SIZE, rx_buf, RX_SIZE, 1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    switch (mode) {
    case 0: {
        /* Route-in: MqttClient_Connect -> WaitType(CONNECT_ACK) */
        MqttConnect conn;
        memset(&conn, 0, sizeof(conn));
        conn.keep_alive_sec = 10;
        conn.clean_session = 1;
        conn.client_id = "fuzz";
    #ifdef WOLFMQTT_V5
        conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
    #endif
        (void)MqttClient_Connect(&client, &conn);
        break;
    }
    case 1: {
        /* Route-in: MqttClient_Publish_ex -> WaitType(PUBLISH_ACK/REC)
         * Drives MqttClient_HandlePacket / Publish_ReadPayload decode path. */
        MqttPublish pub;
        memset(&pub, 0, sizeof(pub));
        std::string topic = "t";
        pub.topic_name = topic.c_str();
        pub.topic_name_len = (word16)topic.size();
        pub.qos = MQTT_QOS_1;
        pub.packet_id = 1;
        static byte payload[4] = { 'a', 'b', 'c', 'd' };
        pub.buffer = payload;
        pub.total_len = sizeof(payload);
    #ifdef WOLFMQTT_V5
        pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
    #endif
        (void)MqttClient_Publish_ex(&client, &pub, nullptr);
        break;
    }
    case 2: {
    #ifdef WOLFMQTT_V5
        /* Route-in: MqttClient_Auth -> WaitType(AUTH) */
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        auth.reason_code = MQTT_REASON_CONT_AUTH;
        (void)MqttClient_Auth(&client, &auth);
    #else
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));
        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = "t";
        unsub.packet_id = 1;
        unsub.topic_count = 1;
        unsub.topics = &topic;
        (void)MqttClient_Unsubscribe(&client, &unsub);
    #endif
        break;
    }
    case 3:
    default: {
        /* Anchor route: same entry point as the PoC's reference harness. */
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));
        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = "t";
        unsub.packet_id = 1;
        unsub.topic_count = 1;
        unsub.topics = &topic;
    #ifdef WOLFMQTT_V5
        unsub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
    #endif
        (void)MqttClient_Unsubscribe(&client, &unsub);
        break;
    }
    }

    free(rx_buf);
    free(tx_buf);
    return 0;
}
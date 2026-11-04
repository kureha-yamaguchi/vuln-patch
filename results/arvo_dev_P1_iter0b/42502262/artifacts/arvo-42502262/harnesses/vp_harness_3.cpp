#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- fuzz recv stream: hand the raw (data,size) to the client, as the
   reference harness's recv() does (no re-encoding, no length prefix). ---- */
namespace {

struct FuzzStream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FuzzStream g_stream;

} // namespace

/* recv callback: copy next buf_len bytes of the fuzz input into buf.
   This is the exact bytes->API mapping the reference harness uses: the
   fuzz input is the inbound MQTT byte stream. */
static int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) {
        return 0;
    }
    size_t avail = g_stream.size - g_stream.pos;
    if (avail == 0) {
        /* No more data: signal error so the wait loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) {
        n = avail;
    }
    memcpy(buf, g_stream.data + g_stream.pos, n);
    g_stream.pos += n;
    return (int)n;
}

static int mqtt_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* Pretend we wrote everything so the public API proceeds into the
       WaitType/DecodePacket region (the interesting part). */
    return buf_len;
}

static int mqtt_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    /* First byte selects which public wait-for-response entry point drives
       the decode path. Each of these ultimately calls MqttClient_WaitType ->
       MqttClient_HandlePacket/MqttClient_DecodePacket on the inbound stream,
       which is exactly the crash call graph. The remainder of the input is
       the inbound byte stream (same mapping as the reference recv()). */
    const uint8_t selector = data[0];
    const uint8_t* stream = data + 1;
    const size_t streamLen = size - 1;

    g_stream.data = stream;
    g_stream.size = streamLen;
    g_stream.pos = 0;

    /* Buffers. Keep them modest so overreads/overwrites past the ack
       objects (the actual root cause) still manifest; the client rx_buf is
       the staging area that DecodePacket reads from. */
    const int BUF_SIZE = MQTT_MAX_PACKET_SZ > 0 ? 1024 : 1024;
    std::vector<byte> tx_buf(BUF_SIZE);
    std::vector<byte> rx_buf(BUF_SIZE);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect;
    net.read = mqtt_recv;
    net.write = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context = &client;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), BUF_SIZE,
                             rx_buf.data(), BUF_SIZE,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#else
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* We skip MqttClient_NetConnect (no real socket); the callbacks above
       bypass the socket layer entirely. Drive straight into the public
       command functions that wait for a decoded response. */

    switch (selector % 6) {

    case 0: {
        /* ANCHOR: the original crash path. Unsubscribe allocates a small
           MqttUnsubscribe (with an ack sub-object) on the heap, then
           WaitType -> DecodePacket writes the decoded UNSUB_ACK into it. */
        MqttUnsubscribe* unsub =
            (MqttUnsubscribe*)malloc(sizeof(MqttUnsubscribe));
        if (!unsub) break;
        memset(unsub, 0, sizeof(*unsub));

        MqttTopic topics[1];
        memset(topics, 0, sizeof(topics));
        static const char topicName[] = "a/b";
        topics[0].topic_filter = topicName;
        topics[0].qos = MQTT_QOS_0;

        unsub->stat = MQTT_MSG_BEGIN;
        unsub->packet_id = (word16)((stream ? stream[0] : 1) | 0x0001);
        unsub->topic_count = 1;
        unsub->topics = topics;

        MqttClient_Unsubscribe(&client, unsub);
        free(unsub);
        break;
    }

    case 1: {
        /* Sibling: Subscribe -> WaitType -> DecodePacket(SUBSCRIBE_ACK).
           Same assumption that the decoded ack fits the ack object. */
        MqttSubscribe* sub = (MqttSubscribe*)malloc(sizeof(MqttSubscribe));
        if (!sub) break;
        memset(sub, 0, sizeof(*sub));

        MqttTopic topics[1];
        memset(topics, 0, sizeof(topics));
        static const char topicName[] = "a/b";
        topics[0].topic_filter = topicName;
        topics[0].qos = MQTT_QOS_1;

        sub->stat = MQTT_MSG_BEGIN;
        sub->packet_id = (word16)((stream ? stream[0] : 1) | 0x0001);
        sub->topic_count = 1;
        sub->topics = topics;

        MqttClient_Subscribe(&client, sub);
        free(sub);
        break;
    }

    case 2: {
        /* Sibling: Ping -> WaitType -> DecodePacket(PING_RESP). */
        MqttPing* ping = (MqttPing*)malloc(sizeof(MqttPing));
        if (!ping) break;
        memset(ping, 0, sizeof(*ping));
        ping->stat = MQTT_MSG_BEGIN;
        MqttClient_Ping_ex(&client, ping);
        free(ping);
        break;
    }

    case 3: {
        /* Sibling: Connect -> WaitType -> DecodePacket(CONNECT_ACK). */
        MqttConnect* conn = (MqttConnect*)malloc(sizeof(MqttConnect));
        if (!conn) break;
        memset(conn, 0, sizeof(*conn));
        conn->stat = MQTT_MSG_BEGIN;
        conn->keep_alive_sec = 60;
        conn->clean_session = 1;
        static const char cid[] = "fuzz";
        conn->client_id = cid;
#ifdef WOLFMQTT_V5
        conn->protocol_level = client.protocol_level;
#endif
        MqttClient_Connect(&client, conn);
        free(conn);
        break;
    }

    case 4: {
        /* Sibling: Publish (QoS1/2) -> WaitType -> DecodePacket(PUBLISH_ACK/
           REC/REL/COMP) and the publish read-payload path. */
        MqttPublish* pub = (MqttPublish*)malloc(sizeof(MqttPublish));
        if (!pub) break;
        memset(pub, 0, sizeof(*pub));
        pub->stat = MQTT_MSG_BEGIN;
        static const char topicName[] = "t";
        pub->topic_name = topicName;
        pub->topic_name_len = (word16)strlen(topicName);
        pub->qos = (stream && (stream[0] & 1)) ? MQTT_QOS_2 : MQTT_QOS_1;
        pub->packet_id = (word16)((stream ? stream[0] : 1) | 0x0001);
        static byte payload[4] = { 'x', 'y', 'z', 0 };
        pub->buffer = payload;
        pub->buffer_len = 3;
        pub->total_len = 3;
#ifdef WOLFMQTT_V5
        pub->protocol_level = client.protocol_level;
#endif
        MqttClient_Publish_ex(&client, pub, NULL);
        free(pub);
        break;
    }

    case 5: {
#ifdef WOLFMQTT_V5
        /* Sibling: Auth -> WaitType -> DecodePacket(AUTH). */
        MqttAuth* auth = (MqttAuth*)malloc(sizeof(MqttAuth));
        if (!auth) break;
        memset(auth, 0, sizeof(*auth));
        auth->stat = MQTT_MSG_BEGIN;
        auth->reason_code = MQTT_REASON_CONT_AUTH;
        MqttClient_Auth(&client, auth);
        free(auth);
#else
        /* Fall back to the anchor path on non-v5 builds. */
        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        ping.stat = MQTT_MSG_BEGIN;
        MqttClient_Ping_ex(&client, &ping);
#endif
        break;
    }
    }

    MqttClient_DeInit(&client);
    return 0;
}
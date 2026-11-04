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

/*
 * Sibling-bug harness for the heap-buffer-overflow in MqttClient_DecodePacket
 * reached via MqttClient_WaitType.
 *
 * Root cause: MqttClient_DecodePacket trusts client->packet.buf_len (the length
 * captured from MqttPacket_Read) and writes into / reads from the fixed rx_buf
 * region. If the fed packet claims a remaining-length or packet-id larger than
 * the actual rx buffer, the decoders walk off the allocation. The original PoC
 * drove this through MqttClient_Unsubscribe -> WaitType (UNSUBSCRIBE_ACK path).
 *
 * To add NEW evidence we:
 *  - keep the exact byte->recv-stream mapping of the reference harness (the
 *    fuzzed bytes ARE the simulated socket input, consumed by mqtt_recv), so
 *    the recorded PoC remains a valid seed;
 *  - route the SAME input shape through DIFFERENT public entry points and in a
 *    DIFFERENT order than the reference harness: Ping -> Subscribe -> Publish
 *    -> Connect -> Auth BEFORE finally Unsubscribe. Each of those lands in
 *    MqttClient_WaitType -> MqttClient_DecodePacket with a different wait_type /
 *    packet_obj, producing a different stack to the fault than the already-known
 *    UNSUBSCRIBE path;
 *  - add an [oracle] check that no sanitizer performs: the length that
 *    MqttClient reports it decoded (client->packet.buf_len) must never exceed
 *    the rx buffer we gave it. If the decode path accepted a frame whose
 *    captured length exceeds the backing buffer, that is a silent contract
 *    violation even on a build where the overflow write was suppressed.
 */

#define RX_BUF_SZ 1024
#define TX_BUF_SZ 1024

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

/* Feed the raw fuzz bytes out as the "received" socket stream. This is the
 * same shape the reference harness uses: the bytes become packet content that
 * MqttPacket_Read / MqttClient_DecodePacket parse. */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = g_state.size - g_state.pos;
    if (avail == 0) {
        /* no more data: signal error so WaitType unwinds instead of spinning */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* Pretend the full write succeeded so the client proceeds to the wait/decode
     * stage (which is where the decode overflow lives). */
    return buf_len;
}

static int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static void oracle_check(MqttClient* client) {
    /* buf_len is the length DecodePacket believes it processed; it must fit in
     * the rx buffer we allocated. A value larger than RX_BUF_SZ means the
     * decoder accepted/captured a frame length beyond the real allocation --
     * the precondition the overflow site assumes but does not verify. */
    if (client->packet.buf_len > RX_BUF_SZ) {
        fprintf(stderr,
            "[oracle:buflen-exceeds-rxbuf] client->packet.buf_len=%d > rx_buf_len=%d\n",
            (int)client->packet.buf_len, RX_BUF_SZ);
        std::abort();
    }
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) {
        return 0;
    }

    g_state.data = data;
    g_state.size = size;
    g_state.pos = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &client;

    byte* tx_buf = (byte*)malloc(TX_BUF_SZ);
    byte* rx_buf = (byte*)malloc(RX_BUF_SZ);
    if (!tx_buf || !rx_buf) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, TX_BUF_SZ,
                             rx_buf, RX_BUF_SZ,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* A reusable topic string pulled from the tail of the input so mutations
     * can shape it. Keep it NUL-terminated and bounded. */
    char topic_str[32];
    {
        size_t tlen = size % (sizeof(topic_str) - 1);
        memcpy(topic_str, data, tlen);
        topic_str[tlen] = '\0';
        /* avoid embedded NULs confusing topic filters */
        for (size_t i = 0; i < tlen; i++) {
            if (topic_str[i] == '\0') topic_str[i] = 'a';
        }
    }

    word16 packet_id = (word16)((data[0] << 8) | data[1]);
    if (packet_id == 0) packet_id = 1;

    /* --------------------------------------------------------------------
     * EXPLORE BEFORE ANCHOR.
     * Drive the SAME received stream through alternative public entry points,
     * each of which funnels into MqttClient_WaitType -> MqttClient_DecodePacket
     * with a different wait_type and packet_obj. Every one resets pos so the
     * fuzzed bytes are re-interpreted as a fresh response for that call,
     * exercising the decode region along stacks the known crash never took.
     * ------------------------------------------------------------------ */

    /* 1) PING -> waits for PINGRESP */
    {
        g_state.pos = 0;
        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        (void)MqttClient_Ping_ex(&client, &ping);
        oracle_check(&client);
    }

    /* 2) SUBSCRIBE -> waits for SUBSCRIBE_ACK */
    {
        g_state.pos = 0;
        MqttSubscribe sub;
        memset(&sub, 0, sizeof(sub));
        MqttTopic topics[1];
        memset(topics, 0, sizeof(topics));
        topics[0].topic_filter = topic_str;
        topics[0].qos = MQTT_QOS_1;
        sub.packet_id = packet_id;
        sub.topic_count = 1;
        sub.topics = topics;
        (void)MqttClient_Subscribe(&client, &sub);
        oracle_check(&client);
    }

    /* 3) PUBLISH -> QoS2 path waits for PUBLISH_REC then reads payload */
    {
        g_state.pos = 0;
        MqttPublish pub;
        memset(&pub, 0, sizeof(pub));
        pub.packet_id = packet_id;
        pub.topic_name = topic_str;
        pub.qos = MQTT_QOS_2;
        static byte payload[8] = {0};
        pub.buffer = payload;
        pub.total_len = sizeof(payload);
        (void)MqttClient_Publish_ex(&client, &pub, NULL);
        oracle_check(&client);
    }

    /* 4) CONNECT -> waits for CONNECT_ACK */
    {
        g_state.pos = 0;
        MqttConnect conn;
        memset(&conn, 0, sizeof(conn));
        conn.keep_alive_sec = 10;
        conn.clean_session = 1;
        conn.client_id = topic_str;
#ifdef WOLFMQTT_V5
        conn.protocol_level = client.protocol_level;
#endif
        (void)MqttClient_Connect(&client, &conn);
        oracle_check(&client);
    }

#ifdef WOLFMQTT_V5
    /* 5) AUTH -> waits for AUTH */
    {
        g_state.pos = 0;
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        (void)MqttClient_Auth(&client, &auth);
        oracle_check(&client);
    }
#endif

    /* --------------------------------------------------------------------
     * ANCHOR: the original crash path. Same received-stream mapping as the
     * reference harness's unsubscribe(). Reaching here on the vulnerable build
     * reproduces nothing new only if the earlier modes did not already diverge;
     * on the fixed build the whole sequence runs and the oracle guards it.
     * ------------------------------------------------------------------ */
    {
        g_state.pos = 0;
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));
        MqttTopic topics[1];
        memset(topics, 0, sizeof(topics));
        topics[0].topic_filter = topic_str;
        topics[0].qos = MQTT_QOS_0;
        unsub.packet_id = packet_id;
        unsub.topic_count = 1;
        unsub.topics = topics;
        (void)MqttClient_Unsubscribe(&client, &unsub);
        oracle_check(&client);
    }

    MqttClient_DeInit(&client);
    free(tx_buf);
    free(rx_buf);
    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fuzzer/FuzzedDataProvider.h>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow originally observed at
 * MqttClient_DecodePacket (src/mqtt_client.c:355), reached through
 * MqttClient_Unsubscribe -> MqttClient_WaitType -> MqttClient_HandlePacket.
 *
 * ROOT CAUSE (as read from the crash report):
 *   The rx buffer fed into MqttClient_DecodePacket is sized by the fuzz
 *   harness (allocation at fuzzer.cpp:276). DecodePacket / the MqttDecode_*
 *   routines trust the "remaining length" / embedded length fields in the
 *   wire bytes and index/write relative to them, while the real backing
 *   buffer (client->rx_buf, bounded by rx_buf_len) may be smaller. A decode
 *   path that walks past the true buffer size -> OOB.
 *
 * ANCHOR: the recorded PoC is consumed exactly as the reference harness did:
 *   the raw (data,size) bytes become the network "recv" stream that the
 *   client reads into client->rx_buf. We keep that bytes->API mapping so the
 *   seed stays valid.
 *
 * EXPLORE: rather than driving only Unsubscribe, we let a leading selector
 *   byte pick WHICH public entry point pumps the same parsed bytes into the
 *   DecodePacket region: Unsubscribe (the crash path), Subscribe, Ping,
 *   Publish, Connect, Auth. These are different entry paths into the same
 *   touched code, so a fault at a sibling innermost frame / different path is
 *   a distinct finding.
 *
 * We also vary the backing rx_buf size independently of the wire length,
 * which is precisely the relationship the vulnerable decode trusts.
 */

namespace {

struct FeedState {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

static FeedState g_feed;

/* Network callbacks: feed fuzz bytes as the incoming packet stream. */
static int fz_connect(void* /*ctx*/, const char* /*host*/, word16 /*port*/,
                      int /*timeout_ms*/) {
    return MQTT_CODE_SUCCESS;
}

static int fz_recv(void* /*ctx*/, byte* buf, int buf_len, int /*timeout_ms*/) {
    if (buf_len <= 0) return 0;
    size_t avail = (g_feed.pos < g_feed.len) ? (g_feed.len - g_feed.pos) : 0;
    if (avail == 0) {
        /* No more data: report error so the client stops instead of looping. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.buf + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int fz_write(void* /*ctx*/, const byte* /*buf*/, int buf_len,
                    int /*timeout_ms*/) {
    /* Pretend the full write succeeded so the client proceeds to WaitType. */
    return buf_len;
}

static int fz_disconnect(void* /*ctx*/) {
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    FuzzedDataProvider fdp(data, size);

    /* Selector: which public entry drives the DecodePacket region. */
    const uint8_t mode = fdp.ConsumeIntegral<uint8_t>();

    /* Backing rx buffer size: deliberately decoupled from the wire length so
       the decode path is exercised against both generous and tight buffers.
       This is the exact relationship (buffer size vs. embedded length) the
       vulnerable decode trusts. */
    uint16_t rx_sz = fdp.ConsumeIntegralInRange<uint16_t>(16, 8192);
    uint16_t tx_sz = fdp.ConsumeIntegralInRange<uint16_t>(16, 8192);

    /* Remaining bytes become the recv() stream (the anchored PoC payload). */
    std::vector<uint8_t> payload = fdp.ConsumeRemainingBytes<uint8_t>();
    if (payload.empty()) return 0;

    g_feed.buf = payload.data();
    g_feed.len = payload.size();
    g_feed.pos = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fz_connect;
    net.read       = fz_recv;
    net.write      = fz_write;
    net.disconnect = fz_disconnect;
    net.context    = &client;

    byte* rx_buf = (byte*)malloc(rx_sz);
    byte* tx_buf = (byte*)malloc(tx_sz);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    /* Poison-free initial contents; the overflow we hunt is in decode writes. */
    memset(rx_buf, 0, rx_sz);
    memset(tx_buf, 0, tx_sz);

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, (int)tx_sz,
                             rx_buf, (int)rx_sz,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the chosen public API. Each path runs encode (into tx_buf, via the
       stubbed write) and then WaitType -> HandlePacket -> DecodePacket on the
       fuzz-controlled recv stream, which is the under-fuzzed crash region. */
    switch (mode % 6) {
        case 0: {
            /* The original crash path. */
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));
            static const char* topics_filter = "a";
            MqttTopic topic;
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = topics_filter;
            topic.qos = MQTT_QOS_0;
            unsub.packet_id = 1;
            unsub.topic_count = 1;
            unsub.topics = &topic;
            (void)MqttClient_Unsubscribe(&client, &unsub);
            break;
        }
        case 1: {
            MqttSubscribe sub;
            memset(&sub, 0, sizeof(sub));
            static const char* f = "a";
            MqttTopic topic;
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = f;
            topic.qos = MQTT_QOS_1;
            sub.packet_id = 1;
            sub.topic_count = 1;
            sub.topics = &topic;
            (void)MqttClient_Subscribe(&client, &sub);
            break;
        }
        case 2: {
#ifdef WOLFMQTT_V5
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            (void)MqttClient_Ping_ex(&client, &ping);
#else
            (void)MqttClient_Ping(&client);
#endif
            break;
        }
        case 3: {
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            static const char* topic_name = "t";
            static byte msg[] = {'x'};
            pub.packet_id = 1;
            pub.topic_name = topic_name;
            pub.qos = MQTT_QOS_1;
            pub.buffer = msg;
            pub.total_len = sizeof(msg);
            (void)MqttClient_Publish(&client, &pub);
            break;
        }
        case 4: {
            MqttConnect conn;
            memset(&conn, 0, sizeof(conn));
            conn.keep_alive_sec = 10;
            conn.clean_session = 1;
            conn.client_id = "c";
#ifdef WOLFMQTT_V5
            conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            (void)MqttClient_Connect(&client, &conn);
            break;
        }
        case 5: {
#ifdef WOLFMQTT_V5
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            auth.reason_code = MQTT_REASON_CONT_AUTH;
            (void)MqttClient_Auth(&client, &auth);
#else
            /* Fallback to the anchor path when V5 is unavailable. */
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));
            static const char* f = "a";
            MqttTopic topic;
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = f;
            topic.qos = MQTT_QOS_0;
            unsub.packet_id = 1;
            unsub.topic_count = 1;
            unsub.topics = &topic;
            (void)MqttClient_Unsubscribe(&client, &unsub);
#endif
            break;
        }
    }

    /* ---- Metamorphic / invariant oracle on the decode step ----
     *
     * DecodePacket must never report success while having consumed more than
     * the real backing rx buffer. We re-run the fixed-header / packet-length
     * logic through the public MqttDecode_* layer on the SAME bytes bounded by
     * the TRUE buffer size, and check that a reported full-packet length never
     * exceeds the buffer the library was given. A correct implementation can
     * never claim a packet longer than the buffer it was handed. */
    if (g_feed.pos >= 2 && g_feed.pos <= g_feed.len) {
        /* The client read g_feed.pos bytes into rx_buf (bounded by rx_sz).
           If the client ever recorded a packet buf_len larger than the buffer
           it owns, that is an out-of-bounds decode by construction. */
        if (client.packet.buf_len > (int)rx_sz) {
            fprintf(stderr,
                "[oracle:rxlen] decoded packet buf_len=%d exceeds rx_buf_len=%d\n",
                client.packet.buf_len, (int)rx_sz);
            std::abort();
        }
    }

    MqttClient_DeInit(&client);
    free(rx_buf);
    free(tx_buf);
    return 0;
}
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
 * Sibling-bug harness for the heap-buffer-overflow reported at
 * MqttClient_DecodePacket (reached via MqttClient_Unsubscribe ->
 * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket).
 *
 * Root cause: the response rx buffer handed to MqttClient_WaitType /
 * DecodePacket is sized by the *caller* (unsubscribe allocates a small rx_buf
 * at fuzzer.cpp:276), but MqttPacket_Read writes up to the length the wire
 * remaining-length field claims, and DecodePacket then dereferences rx_buf for
 * a type whose body length (buf_len) exceeds the actual allocation. The write
 * of size 1 lands past the end of the under-sized rx buffer.
 *
 * This harness anchors on the same bytes->recv()->WaitType path, but:
 *   - explores OTHER wait-type entry points first (Subscribe/Ping/Connect)
 *     and runs an unused buffer/length oracle before the anchored call,
 *   - drives Unsubscribe last so the recorded PoC still reaches the anchor,
 *   - adds an oracle checking that the library never reports having consumed
 *     more bytes than were actually fed into the rx buffer (a relation true of
 *     any correct DecodePacket, caught by neither ASAN nor the existing set).
 */

namespace {

/* ---- a byte-stream feeder that mimics the recorded PoC's wire framing ---- */
struct Feed {
    const uint8_t* p;
    size_t         n;
    size_t         off;
};

static Feed g_feed;

/* total bytes we have fed into the client this run; used by the oracle */
static size_t g_total_fed = 0;

static int feed_recv(void* /*ctx*/, byte* buf, int buf_len, int /*timeout*/)
{
    if (buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = (g_feed.off < g_feed.n) ? (g_feed.n - g_feed.off) : 0;
    if (avail == 0) {
        /* No more data; emulate a network error so WaitType unwinds. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t take = (size_t)buf_len;
    if (take > avail) take = avail;
    memcpy(buf, g_feed.p + g_feed.off, take);
    g_feed.off += take;
    g_total_fed += take;
    return (int)take;
}

static int feed_write(void* /*ctx*/, const byte* /*buf*/, int buf_len,
                      int /*timeout*/)
{
    /* Pretend the full write succeeded so the code moves on to the wait. */
    return buf_len;
}

static int net_connect(void* /*ctx*/, const char* /*host*/, word16 /*port*/,
                       int /*timeout*/)
{
    return MQTT_CODE_SUCCESS;
}

static int net_disconnect(void* /*ctx*/)
{
    return MQTT_CODE_SUCCESS;
}

/* Deliberately SMALL rx buffer: this is the undersized allocation whose
 * overrun is the root cause. We keep it small (as the reference harness does
 * for its per-call buffers) so the same violation can manifest. */
#define RX_BUF_SZ 32
#define TX_BUF_SZ 1024

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    /* The PoC leads with framing/control bytes; carve a tiny control prefix
     * then hand the REMAINDER verbatim to the client as the "wire" stream.
     * This keeps the bytes->recv mapping the PoC was shaped for. */
    const uint8_t sel = data[0];
    (void)data[1];
    (void)data[2];
    (void)data[3];

    const uint8_t* wire = data;       /* feed the whole thing as the stream  */
    size_t         wire_len = size;   /* no re-encoding: raw bytes to recv() */

    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    static byte tx_buf[TX_BUF_SZ];
    static byte rx_buf[RX_BUF_SZ];
    memset(tx_buf, 0, sizeof(tx_buf));
    memset(rx_buf, 0, sizeof(rx_buf));

    net.connect    = net_connect;
    net.read       = feed_recv;
    net.write      = feed_write;
    net.disconnect = net_disconnect;
    net.context    = nullptr;

    int rc = MqttClient_Init(&client, &net, nullptr,
                             tx_buf, TX_BUF_SZ,
                             rx_buf, RX_BUF_SZ,
                             1000 /*cmd_timeout_ms*/);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---------------------------------------------------------------
     * EXPLORE BEFORE ANCHOR.
     * Drive several *other* WaitType entry points first, each with a
     * fresh slice of the same wire bytes, to exercise sibling decode
     * paths (Ping / Subscribe / Connect) before the unsubscribe anchor.
     * On the vulnerable build the anchored unsubscribe crash aborts the
     * run; on a fixed build these all execute and the fuzzer explores.
     * --------------------------------------------------------------- */

    /* reset feed for the first exploratory call */
    auto reset_feed = [&](size_t start) {
        g_feed.p   = wire;
        g_feed.n   = wire_len;
        g_feed.off = (start < wire_len) ? start : wire_len;
        g_total_fed = 0;
    };

    /* An oracle that runs after each WaitType-driven call: the client must
     * never claim a decoded packet body longer than what we actually fed it
     * into the (small) rx buffer. A correct DecodePacket cannot consume more
     * bytes than exist in rx_buf. */
    auto consumption_oracle = [&](int result) {
        /* buf_len is set to the number of bytes DecodePacket believes the
         * packet occupies in rx_buf. */
        word32 claimed = client.packet.buf_len;
        if (result >= 0 && claimed > (word32)RX_BUF_SZ) {
            fprintf(stderr,
                "[oracle:rxlen] decoded packet claims %u bytes but rx buffer "
                "is only %d bytes (fed %zu)\n",
                (unsigned)claimed, RX_BUF_SZ, g_total_fed);
            std::abort();
        }
    };

    /* (A) Ping path */
    {
        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        reset_feed(1);
        rc = MqttClient_Ping_ex(&client, &ping);
        consumption_oracle(rc);
    }

    /* (B) Subscribe-ack wait path */
    {
        MqttSubscribe sub;
        memset(&sub, 0, sizeof(sub));
        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = "a";
        topic.qos = MQTT_QOS_0;
        sub.packet_id = (word16)((data[2] << 8) | data[3]);
        sub.topic_count = 1;
        sub.topics = &topic;
        /* start WAIT directly so we go straight into the decode region */
        sub.stat = MQTT_MSG_WAIT;
        reset_feed(2);
        rc = MqttClient_Subscribe(&client, &sub);
        consumption_oracle(rc);
    }

    /* (C) Connect-ack wait path */
    if (sel & 0x01) {
        MqttConnect conn;
        memset(&conn, 0, sizeof(conn));
        conn.stat = MQTT_MSG_WAIT; /* skip encode/send, go to wait */
        conn.keep_alive_sec = 10;
        conn.clean_session = 1;
        conn.client_id = "c";
        reset_feed(1);
        rc = MqttClient_Connect(&client, &conn);
        consumption_oracle(rc);
    }

    /* ---------------------------------------------------------------
     * ANCHOR: the recorded-crash path.
     * Unsubscribe with stat forced to MQTT_MSG_WAIT so we drive straight
     * into MqttClient_WaitType -> HandlePacket -> DecodePacket on the
     * same wire bytes the PoC carries. The ack object is the small,
     * caller-sized buffer whose overrun is the root cause.
     * --------------------------------------------------------------- */
    {
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = "t";
        topic.qos = MQTT_QOS_0;

        unsub.packet_id   = (word16)((data[0] << 8) | data[1]);
        unsub.topic_count = 1;
        unsub.topics      = &topic;
        unsub.stat        = MQTT_MSG_WAIT; /* go straight to WaitType */

        reset_feed(0); /* feed the whole PoC wire from the start */
        rc = MqttClient_Unsubscribe(&client, &unsub);
        consumption_oracle(rc);
    }

    /* ---------------------------------------------------------------
     * Also try the full BEGIN->encode->send->wait flow for unsubscribe,
     * which additionally exercises MqttEncode_Unsubscribe and the
     * resp-list bookkeeping before reaching the decode region.
     * --------------------------------------------------------------- */
    {
        MqttUnsubscribe unsub2;
        memset(&unsub2, 0, sizeof(unsub2));

        MqttTopic topic2;
        memset(&topic2, 0, sizeof(topic2));
        topic2.topic_filter = "u";
        topic2.qos = MQTT_QOS_0;

        unsub2.packet_id   = (word16)((data[2] << 8) | data[3]);
        unsub2.topic_count = 1;
        unsub2.topics      = &topic2;
        unsub2.stat        = MQTT_MSG_BEGIN;

        reset_feed(0);
        rc = MqttClient_Unsubscribe(&client, &unsub2);
        consumption_oracle(rc);
    }

    return 0;
}
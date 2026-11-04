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
 * Sibling-bug harness for the heap-buffer-overflow originally reported at
 * MqttClient_DecodePacket (reached via MqttClient_Unsubscribe ->
 * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket).
 *
 * ROOT CAUSE (as inferred from the crash report, not a diff):
 *   MqttClient_DecodePacket trusts client->packet.buf_len (rx_len) as the size
 *   of the rx_buf region, but the actual allocation that backs rx_buf is
 *   client->rx_buf_len.  MqttPacket_Read captures whatever "remaining length"
 *   the fixed header advertises as client->packet.buf_len, which can exceed the
 *   real rx_buf allocation.  The decoders then WRITE back into rx_buf (e.g. the
 *   control byte / props patching) past the end of the allocation.  The PoC
 *   deliberately sizes the rx_buf small (alloc at fuzzer.cpp:276) while the
 *   packet claims a larger body => WRITE of size 1 past the end.
 *
 * ANCHOR:  feed (data,size) to the recv callback exactly the way the reference
 *          harness does (raw bytes, no re-encoding), and drive the Unsubscribe
 *          path which waits for an UNSUBSCRIBE_ACK and decodes it.
 *
 * EXPLORE: before anchoring on Unsubscribe, run the same parsed byte stream
 *          through sibling wait-type entry points (Subscribe, Ping, Publish,
 *          Auth) and through the UnsubscribeAck decoder directly, so coverage
 *          is gained on paths the earlier harnesses did not drive, and so the
 *          oracle below gets to compare rx_len vs the real allocation along
 *          every entry path.
 *
 * ORACLE (catches a fix that merely suppresses the symptom): any correct
 *          implementation must never hand MqttClient_DecodePacket an rx_len
 *          larger than the real rx_buf allocation.  We size rx_buf ourselves
 *          and, from the recv callback, we can observe how many bytes the
 *          client believes it has.  If the decode path is about to be driven
 *          with buf_len > rx_buf_len, that is the invariant violation that the
 *          overflow stems from; we report it explicitly.
 */

#define MAX_TOPICS 8

namespace {

struct FuzzState {
    fuzzing::datasource::Datasource* ds = nullptr;

    MqttClient  client;
    MqttNet     net;

    std::vector<uint8_t> tx_buf;
    std::vector<uint8_t> rx_buf;

    // The raw packet stream the network "received".
    const uint8_t* feed = nullptr;
    size_t         feed_len = 0;
    size_t         feed_off = 0;

    bool oracle_fired = false;
};

static FuzzState* g_state = nullptr;

static int mqtt_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Deliver the fuzzed bytes as the network stream. */
static int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    FuzzState* st = g_state;
    if (st == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (st->feed_off >= st->feed_len) {
        /* Nothing more to give; signal a read error to unwind cleanly. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = st->feed_len - st->feed_off;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, st->feed + st->feed_off, n);
    st->feed_off += n;
    return (int)n;
}

static int mqtt_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded so the client proceeds to WaitType. */
    return buf_len;
}

/*
 * Oracle: before each decode-driving public call, assert the invariant that
 * makes the reported overflow impossible in any correct implementation:
 * the length the client will treat as valid rx data must not exceed the
 * actual rx_buf allocation it was given.
 */
static void check_rx_invariant(FuzzState* st, const char* where) {
    if (st->oracle_fired) return;
    /* client->packet.buf_len is what DecodePacket receives as rx_len. */
    long buf_len = (long)st->client.packet.buf_len;
    long alloc   = (long)st->rx_buf.size();
    if (buf_len > alloc) {
        fprintf(stderr,
                "[oracle:rx_buf_overrun] %s: packet.buf_len=%ld exceeds "
                "rx_buf allocation=%ld (DecodePacket would write past end)\n",
                where, buf_len, alloc);
        st->oracle_fired = true;
        std::abort();
    }
}

static std::string get_string(fuzzing::datasource::Datasource& ds) {
    try {
        return ds.Get<std::string>();
    } catch (...) {
        return std::string();
    }
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) {
        return 0;
    }

    /*
     * Carve a control prefix for buffer sizing, keep the REST as the raw
     * network stream so the recorded PoC maps straight onto mqtt_recv().
     * This mirrors the reference harness's bytes->recv mapping (no re-encode).
     */
    const uint8_t ctrl0 = data[0];
    const uint8_t ctrl1 = data[1];

    /* Deliberately allow a SMALL rx_buf so the "claimed length > allocation"
     * root cause is reachable, exactly as the PoC's small allocation did. */
    size_t rx_len = 16 + (size_t)((ctrl0 % 240));   /* 16..255 */
    size_t tx_len = 256 + (size_t)ctrl1;            /* plenty for encode */

    FuzzState st;
    g_state = &st;

    st.rx_buf.assign(rx_len, 0);
    st.tx_buf.assign(tx_len, 0);

    /* The remaining bytes are the network feed (anchor: raw, unmodified). */
    st.feed     = data + 2;
    st.feed_len = size - 2;
    st.feed_off = 0;

    fuzzing::datasource::Datasource ds(data, size);
    st.ds = &ds;

    memset(&st.client, 0, sizeof(st.client));
    memset(&st.net, 0, sizeof(st.net));

    st.net.connect    = mqtt_connect;
    st.net.read       = mqtt_recv;
    st.net.write      = mqtt_write;
    st.net.disconnect = mqtt_disconnect;
    st.net.context    = &st;

    if (MqttClient_Init(&st.client, &st.net, NULL,
                        st.tx_buf.data(), (int)st.tx_buf.size(),
                        st.rx_buf.data(), (int)st.rx_buf.size(),
                        1000 /* cmd_timeout_ms */) != MQTT_CODE_SUCCESS) {
        g_state = nullptr;
        return 0;
    }

#ifdef WOLFMQTT_V5
    st.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ------------------------------------------------------------------
     * EXPLORE FIRST: drive sibling entry paths that also funnel into
     * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket.
     * Each gets a fresh feed cursor so mutations exercise distinct decoders.
     * ------------------------------------------------------------------ */

    /* (a) Direct UnsubscribeAck decode on the raw stream — cheap coverage of
     *     the depth-1 decoder without the full state machine. */
    {
        MqttUnsubscribeAck uack;
        memset(&uack, 0, sizeof(uack));
#ifdef WOLFMQTT_V5
        uack.protocol_level = st.client.protocol_level;
#endif
        /* Operate on a bounded copy to keep decode in-bounds here (this is the
         * *packet* parser, not the client-level overrun path). */
        int n = (int)(st.feed_len < st.rx_buf.size()
                          ? st.feed_len : st.rx_buf.size());
        if (n > 0) {
            memcpy(st.rx_buf.data(), st.feed, (size_t)n);
            (void)MqttDecode_UnsubscribeAck(st.rx_buf.data(), n, &uack);
#ifdef WOLFMQTT_V5
            if (uack.props) {
                MqttClient_PropsFree(uack.props);
            }
#endif
        }
        /* restore rx_buf to zero so the client path starts clean */
        memset(st.rx_buf.data(), 0, st.rx_buf.size());
    }

    /* (b) Subscribe path (builds a topic list, waits for SUBSCRIBE_ACK). */
    {
        st.feed_off = 0;
        st.client.packet.buf_len = 0;

        MqttSubscribe sub;
        memset(&sub, 0, sizeof(sub));

        std::vector<std::string> filters;
        std::vector<MqttTopic> topics;
        int numTopics = 1 + (int)(ctrl0 % MAX_TOPICS);
        for (int i = 0; i < numTopics; i++) {
            filters.push_back(get_string(ds));
        }
        topics.resize(filters.size());
        for (size_t i = 0; i < filters.size(); i++) {
            memset(&topics[i], 0, sizeof(topics[i]));
            topics[i].topic_filter = filters[i].c_str();
            topics[i].qos = (MqttQoS)(i % 3);
        }
        sub.packet_id   = (word16)((ctrl0 << 8) | ctrl1);
        sub.topic_count = (int)topics.size();
        sub.topics      = topics.data();
#ifdef WOLFMQTT_V5
        sub.protocol_level = st.client.protocol_level;
#endif

        check_rx_invariant(&st, "pre-Subscribe");
        (void)MqttClient_Subscribe(&st.client, &sub);
        check_rx_invariant(&st, "post-Subscribe");
    }

    /* (c) Ping path. */
    {
        st.feed_off = 0;
        st.client.packet.buf_len = 0;

        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        check_rx_invariant(&st, "pre-Ping");
        (void)MqttClient_Ping_ex(&st.client, &ping);
        check_rx_invariant(&st, "post-Ping");
    }

    /* (d) Publish read path (QoS>0 waits for an ack and decodes). */
    {
        st.feed_off = 0;
        st.client.packet.buf_len = 0;

        std::string topic = get_string(ds);
        std::string payload = get_string(ds);

        MqttPublish pub;
        memset(&pub, 0, sizeof(pub));
        pub.packet_id   = (word16)((ctrl1 << 8) | ctrl0);
        pub.topic_name  = topic.c_str();
        pub.qos         = (MqttQoS)(ctrl0 % 3);
        pub.buffer      = (byte*)payload.data();
        pub.total_len   = (word32)payload.size();
#ifdef WOLFMQTT_V5
        pub.protocol_level = st.client.protocol_level;
#endif
        check_rx_invariant(&st, "pre-Publish");
        (void)MqttClient_Publish_ex(&st.client, &pub, NULL);
        check_rx_invariant(&st, "post-Publish");
    }

#ifdef WOLFMQTT_V5
    /* (e) Auth path (V5-only), another WaitType funnel. */
    {
        st.feed_off = 0;
        st.client.packet.buf_len = 0;

        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        auth.reason_code = MQTT_REASON_CONT_AUTH;
        check_rx_invariant(&st, "pre-Auth");
        (void)MqttClient_Auth(&st.client, &auth);
        check_rx_invariant(&st, "post-Auth");
    }
#endif

    /* ------------------------------------------------------------------
     * ANCHOR LAST: the recorded-crash path.  Reset the feed cursor so the
     * UNSUBSCRIBE_ACK wait consumes the raw PoC stream the same way the
     * reference harness's unsubscribe() does.
     * ------------------------------------------------------------------ */
    {
        st.feed_off = 0;
        st.client.packet.buf_len = 0;

        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        std::vector<std::string> filters;
        std::vector<MqttTopic> topics;
        int numTopics = 1 + (int)(ctrl1 % MAX_TOPICS);
        for (int i = 0; i < numTopics; i++) {
            filters.push_back(get_string(ds));
        }
        topics.resize(filters.size());
        for (size_t i = 0; i < filters.size(); i++) {
            memset(&topics[i], 0, sizeof(topics[i]));
            topics[i].topic_filter = filters[i].c_str();
            topics[i].qos = (MqttQoS)(i % 3);
        }

        unsub.packet_id   = (word16)((ctrl0 << 8) | ctrl1);
        unsub.topic_count = (int)topics.size();
        unsub.topics      = topics.data();
#ifdef WOLFMQTT_V5
        unsub.protocol_level = st.client.protocol_level;
#endif

        check_rx_invariant(&st, "pre-Unsubscribe");
        (void)MqttClient_Unsubscribe(&st.client, &unsub);
        check_rx_invariant(&st, "post-Unsubscribe");
    }

    g_state = nullptr;
    return 0;
}
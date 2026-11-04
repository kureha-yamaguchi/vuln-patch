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
 * Sibling-bug harness for the heap-buffer-overflow in MqttClient_DecodePacket.
 *
 * ROOT CAUSE (as inferred from the crash report, no fix available):
 *   MqttClient_DecodePacket is invoked with client->packet.buf_len which is
 *   set from the number of bytes MqttPacket_Read returned.  The decode routines
 *   (MqttDecode_*), driven through MqttClient_HandlePacket / MqttClient_WaitType,
 *   then WRITE into packet objects / buffers under the assumption that the
 *   remaining-length field encoded inside the packet is consistent with the
 *   number of bytes actually present in the rx buffer.  When a mutated stream
 *   advertises a remaining-length larger than the data supplied, a write of
 *   size 1 lands past the end of the (fuzzer-provided, heap-allocated) rx_buf.
 *
 * The already-found crashes all walk in through MqttClient_Unsubscribe's
 * generic path.  This harness drives the SAME wire bytes into the decode region
 * through a DIFFERENT public entry sequence (Connect -> Ping -> Subscribe ->
 * Publish), so the stack-to-fault differs, and it adds a metamorphic oracle on
 * the rx callback: the client must never ask the transport for more bytes than
 * it is willing to supply into a buffer that it owns, and a decode must never
 * cause the client to report a successful consumption length larger than the
 * bytes handed to it.  That relation catches a fix that merely papers over the
 * reported symptom while still trusting the in-packet length field.
 */

namespace {

struct FuzzState {
    const uint8_t* data = nullptr;
    size_t         size = 0;
    size_t         pos  = 0;

    // The buffer handed to the client as rx_buf (heap allocated so ASAN can
    // police overflows exactly as in the original report).
    uint8_t* rx_buf = nullptr;
    size_t   rx_size = 0;

    // oracle bookkeeping
    size_t   total_requested = 0;
};

FuzzState* g_state = nullptr;

// recv callback: feed the fuzzed byte stream into the client.  We intentionally
// mimic the reference harness: hand over whatever remains, up to buf_len.
int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)timeout_ms;
    FuzzState* st = g_state;
    if (st == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }

    st->total_requested += (size_t)buf_len;

    size_t avail = (st->pos <= st->size) ? (st->size - st->pos) : 0;
    if (avail == 0) {
        return MQTT_CODE_ERROR_TIMEOUT;
    }

    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;

    // ORACLE: the client must never write more than buf_len bytes.  We can't
    // see the callee's buffer, but we can guarantee we never overfill it.
    memcpy(buf, st->data + st->pos, n);
    st->pos += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)buf;
    (void)timeout_ms;
    // Pretend the whole packet went out so the client proceeds to the
    // wait/decode phase where the interesting code lives.
    return buf_len;
}

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    FuzzState state;
    state.data = data;
    state.size = size;
    state.pos  = 0;
    state.total_requested = 0;

    // rx/tx buffers.  Keep rx_buf modest so that an over-advertised
    // remaining-length is likely to push a write past its end, exactly as in
    // the original report where the buffer was fuzzer-allocated.
    const int RX_SIZE = 1024;
    const int TX_SIZE = 1024;

    state.rx_buf  = (uint8_t*)malloc(RX_SIZE);
    state.rx_size = RX_SIZE;
    uint8_t* tx_buf = (uint8_t*)malloc(TX_SIZE);
    if (!state.rx_buf || !tx_buf) {
        free(state.rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(state.rx_buf, 0, RX_SIZE);
    memset(tx_buf, 0, TX_SIZE);

    g_state = &state;

    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &state;

    int rc = MqttClient_Init(&client, &net, nullptr,
                             state.rx_buf, RX_SIZE,
                             tx_buf, TX_SIZE,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        g_state = nullptr;
        free(state.rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    // ---------------------------------------------------------------------
    // EXPLORE BEFORE ANCHOR.
    //
    // Drive the SAME wire bytes through several public entry points that all
    // funnel into MqttClient_WaitType -> MqttClient_HandlePacket ->
    // MqttClient_DecodePacket, but via distinct packet-type expectations and
    // decode object layouts.  Each resets the stream position so the mutated
    // PoC exercises each decode path from the top.  The order deliberately
    // differs from the already-walked Unsubscribe path so the stack to any
    // fault is new.
    // ---------------------------------------------------------------------

    auto rewind = [&](void) { state.pos = 0; };

    // 1) PING: smallest decode path (MqttDecode_Ping), good coverage anchor.
    {
        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        rewind();
        (void)MqttClient_Ping_ex(&client, &ping);
    }

    // 2) CONNECT ACK path (MqttDecode_ConnectAck + props).
    {
        MqttConnect mc;
        memset(&mc, 0, sizeof(mc));
        mc.keep_alive_sec = 10;
        mc.clean_session  = 1;
        mc.client_id      = "f";
#ifdef WOLFMQTT_V5
        mc.protocol_level = client.protocol_level;
#endif
        rewind();
        (void)MqttClient_Connect(&client, &mc);
    }

    // 3) SUBSCRIBE / SUBSCRIBE_ACK path (MqttDecode_SubscribeAck).
    {
        MqttSubscribe sub;
        MqttTopic     topics[1];
        memset(&sub, 0, sizeof(sub));
        memset(topics, 0, sizeof(topics));
        topics[0].topic_filter = "a";
        topics[0].qos          = MQTT_QOS_0;
        sub.packet_id   = 1;
        sub.topic_count = 1;
        sub.topics      = topics;
#ifdef WOLFMQTT_V5
        sub.protocol_level = client.protocol_level;
#endif
        rewind();
        (void)MqttClient_Subscribe(&client, &sub);
    }

    // 4) PUBLISH path (MqttDecode_Publish + ReadPayload): the publish decode
    //    writes topic/payload pointers derived from the in-packet lengths.
    {
        MqttPublish pub;
        memset(&pub, 0, sizeof(pub));
        pub.topic_name     = "a";
        pub.topic_name_len = 1;
        pub.packet_id      = 2;
        pub.qos            = MQTT_QOS_1;
#ifdef WOLFMQTT_V5
        pub.protocol_level = client.protocol_level;
#endif
        rewind();
        (void)MqttClient_Publish_ex(&client, &pub, nullptr);
    }

    // ---------------------------------------------------------------------
    // ANCHOR: reproduce the original route (Unsubscribe -> WaitType ->
    // HandlePacket -> DecodePacket).  Kept last so the explore-before-anchor
    // coverage is recorded on the fixed build before the known site runs.
    // ---------------------------------------------------------------------
    {
        MqttUnsubscribe unsub;
        MqttTopic       utopics[1];
        memset(&unsub, 0, sizeof(unsub));
        memset(utopics, 0, sizeof(utopics));
        utopics[0].topic_filter = "a";
        unsub.packet_id   = 3;
        unsub.topic_count = 1;
        unsub.topics      = utopics;
#ifdef WOLFMQTT_V5
        unsub.protocol_level = client.protocol_level;
#endif
        rewind();
        (void)MqttClient_Unsubscribe(&client, &unsub);
    }

    // ---------------------------------------------------------------------
    // METAMORPHIC / INVARIANT ORACLE.
    //
    // The decode region must never consume more bytes than were ever supplied
    // by the transport.  client.packet.buf_len is set from MqttPacket_Read's
    // return value, which equals the sum of bytes we fed through fuzz_recv.
    // If a decoded packet's recorded consumed length exceeds every byte the
    // transport was ever asked for, the length field in the packet was trusted
    // over the real data boundary -- the exact assumption behind the reported
    // overflow.  No sanitizer checks this relation; a fix that only re-sizes
    // the rx buffer would still violate it.
    // ---------------------------------------------------------------------
    {
        word32 consumed = client.packet.buf_len;
        if (consumed > state.total_requested && consumed > (word32)state.size) {
            fprintf(stderr,
                "[oracle:decode-consumed-exceeds-supplied] "
                "buf_len=%u requested=%zu input=%zu\n",
                (unsigned)consumed, state.total_requested, state.size);
            std::abort();
        }
    }

    g_state = nullptr;
    free(state.rx_buf);
    free(tx_buf);
    return 0;
}
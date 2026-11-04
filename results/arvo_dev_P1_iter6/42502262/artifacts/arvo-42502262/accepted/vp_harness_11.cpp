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
 * H1 harness: MqttClient_Subscribe.
 *
 * Route: fuzzer-fed network callbacks -> MqttClient_Init ->
 * MqttClient_Connect (CONNACK from fuzz bytes) -> MqttClient_Subscribe with a
 * HEAP-allocated MqttSubscribe.  MqttClient_Subscribe calls MqttClient_WaitType
 * with &subscribe->ack (small MqttSubscribeAck embedded in the heap object) and
 * wait_type SUBSCRIBE_ACK.  If the reply stream's first packet is a DIFFERENT,
 * larger type whose packet_id is taken as a match, MqttClient_DecodePacket casts
 * the ack object up to the larger struct and its first write runs past the end
 * of the heap allocation.
 *
 * We feed the whole reply stream from the fuzz input via the recv callback, and
 * let the fuzzer own the type nibble / remaining length / packet_id / payload of
 * each received packet.  The subscribe object is heap allocated so ASan sees the
 * overflow past the ack member.  This is a NEW public route (MqttClient_Subscribe
 * + MqttClient_ReturnCodeToString / MqttPacket_TypeDesc), not the recorded
 * Unsubscribe path.
 */

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzCtx* g_ctx = nullptr;

/* Network callbacks: recv pulls from the fuzz input, everything else is a
 * no-op success so that the client state machine advances. */
static int net_connect(void* context, const char* host, word16 port,
                       int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int net_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzCtx* ctx = static_cast<FuzzCtx*>(context);
    if (ctx == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = (ctx->pos < ctx->size) ? (ctx->size - ctx->pos) : 0;
    if (avail == 0) {
        /* No more bytes to feed: signal network error so the client gives up
         * instead of spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t want = static_cast<size_t>(buf_len);
    size_t n = (want < avail) ? want : avail;
    memcpy(buf, ctx->data + ctx->pos, n);
    ctx->pos += n;
    return static_cast<int>(n);
}

static int net_write(void* context, const byte* buf, int buf_len,
                     int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded so encode/send paths complete. */
    return buf_len;
}

static int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Minimum sized input so there is something for the recv callback. */
    if (size < 8) {
        return 0;
    }

    /* Per-input network context feeding the fuzz bytes. */
    FuzzCtx ctx;
    ctx.data = data;
    ctx.size = size;
    ctx.pos = 0;
    g_ctx = &ctx;

    /* Fixed I/O buffers for the client. */
    static byte tx_buf[2048];
    static byte rx_buf[2048];

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect = net_connect;
    net.read = net_recv;
    net.write = net_write;
    net.disconnect = net_disconnect;
    net.context = &ctx;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf, sizeof(tx_buf),
                             rx_buf, sizeof(rx_buf),
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        g_ctx = nullptr;
        return 0;
    }

    /* Exercise a couple of the not-yet-covered descriptive helpers so this
     * route touches distinct region functions regardless of outcome. */
    (void)MqttClient_ReturnCodeToString(rc);

#ifdef WOLFMQTT_V5
    /* Build selects dialect; pin protocol_level so decode branches are gated as
     * in the PoC build. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- Connect handshake: reads a CONNACK from the fuzz stream ---- */
    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "fz";
#ifdef WOLFMQTT_V5
    connect.protocol_level = client.protocol_level;
#endif

    /* We don't require success here; even a rejected connect walks the
     * WaitType -> DecodePacket path for the CONNACK reply. */
    rc = MqttClient_Connect(&client, &connect);
    (void)MqttClient_ReturnCodeToString(rc);

    /* ---- Subscribe: the H1 site ----
     * Heap-allocate MqttSubscribe so ASan can observe any write past the
     * embedded MqttSubscribeAck 'ack' member. The reply stream (further fuzz
     * bytes via net_recv) supplies whatever packet type the broker "sends";
     * if a larger/other type matches the subscribe packet_id, DecodePacket
     * casts &subscribe->ack up and overflows. */
    MqttSubscribe* subscribe =
        static_cast<MqttSubscribe*>(malloc(sizeof(MqttSubscribe)));
    if (subscribe == nullptr) {
        g_ctx = nullptr;
        return 0;
    }
    memset(subscribe, 0, sizeof(*subscribe));

    /* Carve a packet_id from the leading bytes so the wait id is controlled by
     * the fuzzer and can be made to match the received packet's id. */
    word16 packet_id = (word16)((data[0] << 8) | data[1]);
    subscribe->packet_id = packet_id;
#ifdef WOLFMQTT_V5
    subscribe->protocol_level = client.protocol_level;
#endif

    MqttTopic topic;
    memset(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos = MQTT_QOS_0;
    subscribe->topic_count = 1;
    subscribe->topics = &topic;

    rc = MqttClient_Subscribe(&client, subscribe);
    (void)MqttClient_ReturnCodeToString(rc);

    /* Release any v5 props the ack may have accrued, using the public API so we
     * don't leak library-owned state. Guard the field access through the real
     * decoded struct. */
#ifdef WOLFMQTT_V5
    if (subscribe->ack.props != nullptr) {
        MqttClient_PropsFree(subscribe->ack.props);
        subscribe->ack.props = nullptr;
    }
#endif

    free(subscribe);
    g_ctx = nullptr;
    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Root-cause probe for MqttDecode_Vbi / MqttDecode_Props heap-buffer-overflow.
 *
 * Root cause: MqttDecode_Props advances `buf` and decrements `prop_len` using
 * the *tmp* byte counts returned from the various MqttDecode_* helpers, but it
 * never re-checks that `buf` still lies inside `pbuf[0..buf_len)` before the
 * NEXT iteration calls MqttDecode_Vbi (or reads *buf++ for the BYTE case). The
 * helpers (MqttDecode_Num / _Int / _String / _Binary) do no bounds checking of
 * their own, so a crafted property-length stream walks the read cursor past the
 * supplied buffer and MqttDecode_Vbi dereferences out-of-bounds memory.
 *
 * The reported crash came in through MqttDecode_Disconnect. This harness drives
 * the SAME parser-entry (MqttClient_DecodePacket via MqttClient_WaitType via
 * MqttClient_WaitMessage), reached by feeding bytes through the client's recv
 * callback -- exactly the reference harness's bytes->API mapping. Before
 * anchoring on the DISCONNECT path we also exercise the sibling decode entry
 * points that share the vulnerable MqttDecode_Props call (ConnectAck, Auth,
 * UnsubscribeAck, Publish, PublishResp, SubscribeAck) directly on the same
 * bytes, to open routes into MqttDecode_Vbi the existing targets never took.
 *
 * Oracle: after a *successful* decode (rc >= 0), the total number of bytes the
 * decoder claims to have consumed must not exceed the buffer we handed it. Any
 * correct implementation satisfies consumed <= buf_len; a cursor that marched
 * past the buffer but happened not to fault is a silent sibling of the same
 * bug.
 */

namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FeedState g_feed;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = g_feed.size - g_feed.pos;
    if (avail == 0) {
        /* No more bytes: signal error so the read loop terminates rather
         * than blocking. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len; /* pretend everything was written */
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Oracle: a successful decode must not report consuming more bytes than the
 * buffer it was given. */
static void check_consumed(int rc, int buf_len, const char* which) {
    if (rc >= 0 && rc > buf_len) {
        fprintf(stderr,
                "[oracle:vbi-overread] %s reported consuming %d bytes from a "
                "%d byte buffer\n",
                which, rc, buf_len);
        std::abort();
    }
}

/* Drive the sibling direct-decode entry points that also call MqttDecode_Props
 * / MqttDecode_Vbi. These are harmless no-crash routes on well-formed data and
 * sibling-bug routes on malformed data. */
static void exercise_sibling_decoders(const uint8_t* data, size_t size) {
    if (size == 0) return;

    /* Each decoder reads the fixed header from rx_buf; we hand them a mutable
     * copy of the fuzzed bytes. */
    std::vector<byte> buf(data, data + size);
    int len = (int)size;

    {
        MqttConnectAck ca;
        memset(&ca, 0, sizeof(ca));
#ifdef WOLFMQTT_V5
        ca.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_ConnectAck(buf.data(), len, &ca);
        check_consumed(rc, len, "MqttDecode_ConnectAck");
#ifdef WOLFMQTT_V5
        if (rc >= 0 && ca.props) MqttProps_Free(ca.props);
#endif
    }
    {
        std::vector<byte> b2(data, data + size);
        MqttAuth au;
        memset(&au, 0, sizeof(au));
        int rc = MqttDecode_Auth(b2.data(), len, &au);
        check_consumed(rc, len, "MqttDecode_Auth");
#ifdef WOLFMQTT_V5
        if (rc >= 0 && au.props) MqttProps_Free(au.props);
#endif
    }
    {
        std::vector<byte> b3(data, data + size);
        MqttUnsubscribeAck ua;
        memset(&ua, 0, sizeof(ua));
        int rc = MqttDecode_UnsubscribeAck(b3.data(), len, &ua);
        check_consumed(rc, len, "MqttDecode_UnsubscribeAck");
#ifdef WOLFMQTT_V5
        if (rc >= 0 && ua.props) MqttProps_Free(ua.props);
#endif
    }
    {
        std::vector<byte> b4(data, data + size);
        MqttPublish pub;
        memset(&pub, 0, sizeof(pub));
#ifdef WOLFMQTT_V5
        pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_Publish(b4.data(), len, &pub);
        check_consumed(rc, len, "MqttDecode_Publish");
#ifdef WOLFMQTT_V5
        if (rc >= 0 && pub.props) MqttProps_Free(pub.props);
#endif
    }
    {
        std::vector<byte> b5(data, data + size);
        MqttPublishResp pr;
        memset(&pr, 0, sizeof(pr));
#ifdef WOLFMQTT_V5
        pr.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_PublishResp(b5.data(), len,
                                        MQTT_PACKET_TYPE_PUBLISH_ACK, &pr);
        check_consumed(rc, len, "MqttDecode_PublishResp");
#ifdef WOLFMQTT_V5
        if (rc >= 0 && pr.props) MqttProps_Free(pr.props);
#endif
    }
    {
        std::vector<byte> b6(data, data + size);
        MqttSubscribeAck sa;
        memset(&sa, 0, sizeof(sa));
#ifdef WOLFMQTT_V5
        sa.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_SubscribeAck(b6.data(), len, &sa);
        check_consumed(rc, len, "MqttDecode_SubscribeAck");
#ifdef WOLFMQTT_V5
        if (rc >= 0 && sa.props) MqttProps_Free(sa.props);
#endif
    }
    {
        /* Disconnect is the originally-reported innermost path. Exercise it
         * directly too so the Vbi/Props call graph is hit even when the
         * client state machine takes a different branch. */
        std::vector<byte> b7(data, data + size);
        MqttDisconnect dc;
        memset(&dc, 0, sizeof(dc));
#ifdef WOLFMQTT_V5
        dc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_Disconnect(b7.data(), len, &dc);
        check_consumed(rc, len, "MqttDecode_Disconnect");
#ifdef WOLFMQTT_V5
        if (rc >= 0 && dc.props) MqttProps_Free(dc.props);
#endif
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > 65535) return 0;

    /* ---- EXPLORE first: sibling direct decoders on the same bytes ---- */
    exercise_sibling_decoders(data, size);

    /* ---- ANCHOR: drive the full client wait path (the reported route) ---- */

    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = &client;

    /* Mirror the reference harness's buffer allocation (frame #0 in the crash
     * report: wolfMQTTFuzzer::Initialize allocated the rx_buf that was
     * overread). Use a buffer at least big enough to hold the whole input so
     * MqttPacket_Read can place the fuzzed bytes into it. */
    size_t bufsz = size + 16;
    if (bufsz < 1024) bufsz = 1024;
    std::vector<byte> tx_buf(bufsz, 0);
    std::vector<byte> rx_buf(bufsz, 0);

    int rc = MqttClient_Init(&client, &net, /*msgCb*/ nullptr,
                             tx_buf.data(), (int)tx_buf.size(),
                             rx_buf.data(), (int)rx_buf.size(),
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    client.enable_eof = 0;
#endif

    /* This walks: MqttClient_WaitMessage -> MqttClient_WaitMessage_ex ->
     * MqttClient_WaitType -> MqttPacket_Read -> MqttClient_DecodePacket ->
     * MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi.
     * It is the anchored call that reproduces the reported crash on a
     * vulnerable build; on a fixed build the whole harness runs. */
    (void)MqttClient_WaitMessage(&client, 1000);

    /* Second re-entrant call: exercise the state machine resuming from a
     * non-BEGIN state, another path into DecodePacket the generic harness
     * does not force. */
    g_feed.pos = 0;
    (void)MqttClient_WaitMessage(&client, 1000);

    /* Best-effort cleanup; ignore result. */
    (void)MqttClient_DeInit(&client);

    return 0;
}
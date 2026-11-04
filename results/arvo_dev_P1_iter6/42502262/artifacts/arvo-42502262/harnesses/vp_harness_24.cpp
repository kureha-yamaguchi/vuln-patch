#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* ---- transport feeding a fuzzer-controlled broker reply ---- */
namespace {

struct FuzzNet {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

static int net_connect(void* ctx, const char* host, word16 port, int t) {
    (void)ctx; (void)host; (void)port; (void)t;
    return MQTT_CODE_SUCCESS;
}

static int net_recv(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzNet* n = static_cast<FuzzNet*>(ctx);
    if (n == nullptr || n->pos >= n->len) {
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    int avail = (int)(n->len - n->pos);
    int take = (buf_len < avail) ? buf_len : avail;
    if (take <= 0) {
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    memcpy(buf, n->buf + n->pos, (size_t)take);
    n->pos += (size_t)take;
    return take;
}

static int net_write(void* ctx, const byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)buf; (void)timeout_ms;
    /* Pretend everything was written so Connect proceeds to WaitType. */
    return buf_len;
}

static int net_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least: 1 ctrl byte + something for the reply body. */
    if (size < 4) {
        return 0;
    }

    /* Carve a control byte that lets the fuzzer pick which non-CONNACK packet
     * type the broker reply starts with. We DELIBERATELY do not clamp this to
     * CONNACK: the whole point is to let a mismatched wire type reach
     * MqttClient_DecodePacket, which will cast &connect->ack (small
     * MqttConnectAck) up to a larger struct. */
    const uint8_t ctrl = data[0];
    const uint8_t* body = data + 1;
    size_t body_len = size - 1;

    /* Build the broker reply IN THE HARNESS so the fuzzer starts inside the
     * right dialect. We splice the fuzzer bytes into the fixed-header type
     * nibble and the packet body. The type nibble is taken low-bits of ctrl so
     * mutations freely roam the MQTT control-packet type space (1..15). */
    static uint8_t reply[8192];
    size_t rlen = 0;

    byte type_nibble = (byte)((ctrl & 0x0F));
    if (type_nibble == 0) {
        type_nibble = (byte)((ctrl >> 4) & 0x0F);
        if (type_nibble == 0) type_nibble = MQTT_PACKET_TYPE_PUBLISH;
    }
    byte flags = (byte)((ctrl >> 4) & 0x0F);

    /* MQTT fixed header: [type|flags] then remaining-length VBI, then body. */
    reply[rlen++] = (byte)((type_nibble << 4) | flags);

    /* Clamp the body we splice in so the whole reply fits. */
    size_t copy = body_len;
    if (copy > sizeof(reply) - 8) {
        copy = sizeof(reply) - 8;
    }

    /* Encode remaining length as a (possibly multi-byte) VBI derived from the
     * fuzz input itself, so the fuzzer owns the length field too. We reserve
     * room, encode later. First build body in a temp, then assemble. */
    /* Simpler: single-byte remaining length matching the copied body if it
     * fits in 7 bits; otherwise fall back to the raw low byte from the input so
     * the parser can desynchronise (valid sibling exploration). */
    size_t remain = copy;
    if (remain <= 0x7F) {
        reply[rlen++] = (byte)remain;
    } else {
        /* two-byte VBI */
        reply[rlen++] = (byte)((remain & 0x7F) | 0x80);
        reply[rlen++] = (byte)((remain >> 7) & 0x7F);
    }

    memcpy(reply + rlen, body, copy);
    rlen += copy;

    /* ---- one-time-ish library objects; keep per-input work small ---- */
    MqttClient client;
    MqttNet net;
    FuzzNet fn;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));
    memset(&fn, 0, sizeof(fn));

    fn.buf = reply;
    fn.len = rlen;
    fn.pos = 0;

    net.connect = net_connect;
    net.read = net_recv;
    net.write = net_write;
    net.disconnect = net_disconnect;
    net.context = &fn;

    static uint8_t tx_buf[2048];
    static uint8_t rx_buf[2048];
    memset(tx_buf, 0, sizeof(tx_buf));
    memset(rx_buf, 0, sizeof(rx_buf));

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, (int)sizeof(tx_buf),
                             rx_buf, (int)sizeof(rx_buf),
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* v5 enables the props-decode branch and the protocol_level write that is
     * the first out-of-bounds store in DecodePacket. Drive that dialect. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#else
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* Heap-allocate the connect struct so &connect->ack (a small
     * MqttConnectAck embedded inside it) is on the heap, mirroring the PoC's
     * heap allocation of the ack object. */
    MqttConnect* connect = (MqttConnect*)calloc(1, sizeof(MqttConnect));
    if (connect == NULL) {
        return 0;
    }

    static const char kClientId[] = "fuzz";
    connect->client_id = kClientId;
    connect->keep_alive_sec = 60;
    connect->clean_session = 1;
#ifdef WOLFMQTT_V5
    connect->protocol_level = client.protocol_level;
#endif
    connect->stat = MQTT_MSG_BEGIN;

    /* --- Metamorphic / type-equality oracle ---------------------------------
     * Before the library casts the connect->ack object based on the wire type,
     * record what type the object was allocated for (CONNECT_ACK) versus what
     * type the broker actually sent. Any correct implementation must not treat
     * a received packet of a different type as if it were a MqttConnectAck;
     * doing so is exactly the unchecked cast behind the reported overflow.
     * We can't observe the internal cast directly, but we can surface the
     * disagreement the library is about to act on. This is advisory and never
     * aborts on inputs the library would legitimately reject. */
    {
        MqttPacketType wire_type =
            (MqttPacketType)type_nibble;
        const char* wire_desc = MqttPacket_TypeDesc(wire_type);
        const char* want_desc =
            MqttPacket_TypeDesc(MQTT_PACKET_TYPE_CONNECT_ACK);
        if (wire_type != MQTT_PACKET_TYPE_CONNECT_ACK &&
            wire_type != MQTT_PACKET_TYPE_RESERVED) {
            /* Not an abort: just note the mismatch route being exercised so
             * the crash stack / logs show we drove a wrong-type reply into the
             * connect handshake, distinct from the recorded unsubscribe PoC. */
            fprintf(stderr,
                "[route:connect] wire=%s want=%s (driving mismatched reply)\n",
                wire_desc ? wire_desc : "?",
                want_desc ? want_desc : "?");
        }
    }

    /* Primary assigned entry point: drive the connect handshake. This reaches
     * MqttClient_Connect -> MqttClient_WaitType(&connect->ack,
     * MQTT_PACKET_TYPE_CONNECT_ACK) -> MqttClient_HandlePacket ->
     * MqttClient_DecodePacket, where a non-CONNACK wire type casts the small
     * ack object to a larger struct and writes past it. */
    rc = MqttClient_Connect(&client, connect);
    (void)rc;

#ifdef WOLFMQTT_V5
    /* If decode allocated props on the ack object, release them through the
     * public API so we don't leak and don't double-free library-owned memory. */
    if (connect->ack.props != NULL) {
        MqttClient_PropsFree(connect->ack.props);
        connect->ack.props = NULL;
    }
#endif

    free(connect);
    return 0;
}
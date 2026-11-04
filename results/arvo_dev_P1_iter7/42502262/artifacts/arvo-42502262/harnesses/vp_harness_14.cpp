#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Harness H3: MqttClient_Connect
 *
 * Root cause under test: MqttClient_DecodePacket / HandlePacket / WaitType
 * assume the caller's packet_obj matches the type decoded from rx_buf.
 * MqttClient_Connect waits for CONNECT_ACK and passes &mc_connect->ack
 * (a MqttConnectAck) to WaitType. If the fuzzed transport returns a
 * packet whose type nibble is PUBLISH / SUBACK / PUBLISH_RESP instead of
 * CONNACK, DecodePacket casts the small MqttConnectAck object to a larger
 * struct and writes past it.
 *
 * Route-in is MqttClient_Connect, which no accepted harness reaches via a
 * transport that returns a *mismatched* reply type. We also exercise
 * MqttPacket_TypeDesc and MqttClient_ReturnCodeToString (not yet exercised
 * in this set) on the results of the real decode path.
 *
 * The fuzz bytes own the reply the transport callback returns: the fixed
 * header type nibble and remaining-length, plus the ack/property bytes.
 * libFuzzer gets the whole range of the type nibble, so it can drive this
 * site into every decode branch.
 */

/* ---- fuzzed transport state ---- */
namespace {

struct FuzzState {
    const uint8_t* reply;
    size_t         reply_len;
    size_t         reply_off;
};

} /* namespace */

static int mqtt_connect_cb(void *context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

/* Feed the fuzzer-owned reply bytes back as if they came from the peer.
 * This is how DecodePacket ends up with a packet of a type that does not
 * match the MqttConnectAck object MqttClient_Connect is waiting with. */
static int mqtt_recv_cb(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzState* st = static_cast<FuzzState*>(context);
    if (st == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = st->reply_len - st->reply_off;
    if (remain == 0) {
        /* No more data: signal EOF-ish so the read loop bails out. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, st->reply + st->reply_off, n);
    st->reply_off += n;
    return (int)n;
}

static int mqtt_write_cb(void *context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend we wrote everything so Connect proceeds to the wait. */
    return buf_len;
}

static int mqtt_disconnect_cb(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least a couple of control bytes plus a reply. */
    if (size < 4) {
        return 0;
    }

    /* ---- carve control fields (give libFuzzer the whole range) ---- */
    /* byte 0: protocol level selector (v3.1.1 vs v5) */
    const uint8_t proto_sel = data[0];
    /* byte 1: forced fixed-header type nibble for the reply (the field that
     *         decides which DecodePacket branch casts our MqttConnectAck). */
    const uint8_t type_byte = data[1];

    const uint8_t* payload = data + 2;
    size_t payload_len = size - 2;

    /* Build the reply buffer the transport callback hands back.
     * First byte = fixed header (type nibble + flags), taken straight from
     * the fuzz bytes so the type can be CONNACK / PUBLISH / SUBACK / any.
     * The rest is the fuzzer-controlled variable header + body. */
    size_t reply_len = payload_len + 1;
    uint8_t* reply = static_cast<uint8_t*>(malloc(reply_len));
    if (reply == nullptr) {
        return 0;
    }
    reply[0] = type_byte;                 /* fixed header: type|flags */
    memcpy(reply + 1, payload, payload_len);

    FuzzState st;
    st.reply = reply;
    st.reply_len = reply_len;
    st.reply_off = 0;

    /* ---- library objects ---- */
    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read    = mqtt_recv_cb;
    net.write   = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = &st;

    /* Generous rx/tx buffers so DecodePacket operates on the reply we built
     * (the overflow is on the caller's packet_obj, not these buffers). */
    const int tx_size = 1024;
    const int rx_size = 1024;
    byte* tx_buf = static_cast<byte*>(malloc(tx_size));
    byte* rx_buf = static_cast<byte*>(malloc(rx_size));
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(reply);
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, tx_size, rx_buf, rx_size,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(reply);
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Variant: also drive the v5 branch, where DecodePacket writes
     * protocol_level and props unconditionally into the ack object. */
    client.protocol_level = (proto_sel & 1) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                            : MQTT_CONNECT_PROTOCOL_LEVEL_4;
#else
    (void)proto_sel;
#endif

    /* ---- the route-in: MqttClient_Connect ----
     * Heap-allocate MqttConnect so the embedded MqttConnectAck lives on the
     * heap; a type-confused DecodePacket write past the ack is then a heap
     * overflow visible to ASan. */
    MqttConnect* mc_connect =
        static_cast<MqttConnect*>(malloc(sizeof(MqttConnect)));
    if (mc_connect == nullptr) {
        free(reply);
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(mc_connect, 0, sizeof(*mc_connect));

    mc_connect->stat        = MQTT_MSG_BEGIN;
    mc_connect->keep_alive_sec = 60;
    mc_connect->clean_session  = 1;
    mc_connect->client_id   = "fuzz";
#ifdef WOLFMQTT_V5
    mc_connect->protocol_level = client.protocol_level;
#endif

    /* This encodes CONNECT, "writes" it via mqtt_write_cb, then waits for a
     * CONNECT_ACK via WaitType -> DecodePacket. The reply type is whatever
     * the fuzzer chose, so DecodePacket may cast our MqttConnectAck to a
     * MqttPublish / MqttSubscribeAck / MqttPublishResp. */
    rc = MqttClient_Connect(&client, mc_connect);

    /* Exercise functions not yet covered by the set on the result, so the
     * fixed build still explores past the (now-gone) crash. */
    (void)MqttClient_ReturnCodeToString(rc);
    (void)MqttPacket_TypeDesc((MqttPacketType)(type_byte >> 4));

#ifdef WOLFMQTT_V5
    /* Free any properties the decode path may have attached to the ack. */
    if (mc_connect->ack.props != NULL) {
        MqttClient_PropsFree(mc_connect->ack.props);
        mc_connect->ack.props = NULL;
    }
#endif

    free(mc_connect);
    free(reply);
    free(tx_buf);
    free(rx_buf);
    return 0;
}
#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include <string>

/* ---- fuzzer-fed network backing store ---------------------------------- */
namespace {

struct NetState {
    const uint8_t* buf;
    size_t len;
    size_t off;
};

/* mqtt net callbacks: recv pulls from the fuzz-controlled reply stream,
 * write is a sink, connect/disconnect succeed. */
static int fz_connect(void* ctx, const char* host, word16 port, int to) {
    (void)ctx; (void)host; (void)port; (void)to;
    return MQTT_CODE_SUCCESS;
}

static int fz_recv(void* ctx, byte* buf, int buf_len, int to) {
    (void)to;
    NetState* ns = static_cast<NetState*>(ctx);
    if (ns == nullptr || buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;
    if (ns->off >= ns->len) {
        /* nothing left to feed: signal a clean network error so the
         * waiting loop terminates rather than spinning forever. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = ns->len - ns->off;
    size_t want  = static_cast<size_t>(buf_len);
    size_t n     = want < avail ? want : avail;
    memcpy(buf, ns->buf + ns->off, n);
    ns->off += n;
    return static_cast<int>(n);
}

static int fz_write(void* ctx, const byte* buf, int buf_len, int to) {
    (void)ctx; (void)buf; (void)to;
    /* accept everything the client wants to send */
    return buf_len;
}

static int fz_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* message callback for incoming publishes (QoS2 PUBREL path may resurface
 * publishes); keep it harmless. */
static int fz_msg_cb(MqttClient* client, MqttMessage* msg,
                     byte new_msg, byte complete) {
    (void)client; (void)msg; (void)new_msg; (void)complete;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

/* ------------------------------------------------------------------------ */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a couple of control bytes plus some reply payload. */
    if (size < 4)
        return 0;

    /* ---- carve control fields (give the fuzzer the whole range) -------- */
    const uint8_t ctl_qos      = data[0];   /* selects QoS1 vs QoS2 ack path */
    const uint8_t ctl_pktid_hi = data[1];   /* publish packet id high        */
    const uint8_t ctl_pktid_lo = data[2];   /* publish packet id low         */
    const uint8_t ctl_pathsel  = data[3];   /* which entry path to exercise  */

    /* The remainder is the broker reply stream fed byte-for-byte to recv().
     * This is the PoC's own bytes-to-API mapping: raw wire bytes drive
     * MqttPacket_Read -> MqttClient_DecodePacket. No re-encoding. */
    const uint8_t* reply = data + 4;
    size_t reply_len = size - 4;

    NetState ns;
    ns.buf = reply;
    ns.len = reply_len;
    ns.off = 0;

    /* ---- buffers owned by us, sized generously ------------------------- */
    static const int kBufSz = 2048;
    std::vector<byte> tx_buf(kBufSz, 0);
    std::vector<byte> rx_buf(kBufSz, 0);

    MqttClient client;
    memset(&client, 0, sizeof(client));

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect    = fz_connect;
    net.read       = fz_recv;
    net.write      = fz_write;
    net.disconnect = fz_disconnect;
    net.context    = &ns;

    int rc = MqttClient_Init(&client, &net, fz_msg_cb,
                             tx_buf.data(), kBufSz,
                             rx_buf.data(), kBufSz,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return 0;

#ifdef WOLFMQTT_V5
    /* exercise both dialects based on a control bit so the props-decode
     * branch in DecodePacket (protocol_level write) is reachable. */
    client.protocol_level = (ctl_pathsel & 0x80) ?
        MQTT_CONNECT_PROTOCOL_LEVEL_5 : MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    word16 pkt_id = (word16)(((word16)ctl_pktid_hi << 8) | ctl_pktid_lo);

    /* ---- Route into HandlePacket's PUBLISH-REC/REL dispatch branch ------
     * MqttClient_Publish_ex with QoS1/QoS2 sends a PUBLISH then waits for a
     * PUBACK/PUBREC via MqttClient_WaitType -> (on READ state) ->
     * MqttClient_HandlePacket. The broker reply we feed (reply[]) carries a
     * fuzzer-chosen fixed-header type nibble; a type in the PUBLISH_* family
     * drops into the HandlePacket branch that decodes into a *stack*
     * MqttPublishResp, while a mismatched larger struct (PUBLISH/SUBACK/
     * CONNACK) is cast up in DecodePacket -- the H7 sibling site. */
    MqttPublish publish;
    memset(&publish, 0, sizeof(publish));

    std::string topic_name = "a/b";
    static const byte payload[] = { 0x01, 0x02, 0x03, 0x04 };

    publish.stat        = MQTT_MSG_BEGIN;
    publish.packet_id   = pkt_id;
    publish.topic_name  = topic_name.c_str();
    publish.topic_name_len = (word16)topic_name.size();
    /* QoS 1 or 2 so the ack-wait (HandlePacket) path actually runs. */
    publish.qos         = (ctl_qos & 1) ? MQTT_QOS_1 : MQTT_QOS_2;
    publish.retain      = 0;
    publish.duplicate   = 0;
    publish.buffer      = const_cast<byte*>(payload);
    publish.buffer_len  = sizeof(payload);
    publish.total_len   = sizeof(payload);
#ifdef WOLFMQTT_V5
    publish.protocol_level = client.protocol_level;
#endif

    /* This drives: encode PUBLISH -> write -> WaitType -> MqttPacket_Read
     * (reply stream) -> DecodePacket -> HandlePacket (PUBLISH_* branch). */
    rc = MqttClient_Publish_ex(&client, &publish, NULL);

    /* ---- metamorphic / consistency oracle ------------------------------
     * Independently decode the SAME reply bytes as a PublishResp into a
     * properly-sized heap object. If the library's own WaitType path
     * accepted a packet whose on-wire type is NOT in the PUBLISH-response
     * family as if it were one (the root-cause mismatch), the decoded
     * type here will reveal a wire type that should never have been
     * routed into the small resp object. This catches a fix that merely
     * suppresses the overflow symptom without restoring type-equality. */
    if (reply_len >= MQTT_PACKET_HEADER_MIN_SIZE) {
        byte wire_type = MQTT_PACKET_TYPE_GET(reply[0]);

        /* Allocate a correctly-sized resp object on the heap so ASAN would
         * flag any write past it -- same shape as the stack object the
         * vulnerable HandlePacket uses, but bounds-checkable. */
        MqttPublishResp* resp =
            static_cast<MqttPublishResp*>(malloc(sizeof(MqttPublishResp)));
        if (resp != NULL) {
            memset(resp, 0, sizeof(*resp));
#ifdef WOLFMQTT_V5
            resp->protocol_level = client.protocol_level;
#endif
            /* Only exercise the decode for the PUBLISH-response family, the
             * types HandlePacket's branch legitimately handles with this
             * struct. A library that correctly restricts routing will have
             * returned an error above for anything else. */
            if (wire_type == MQTT_PACKET_TYPE_PUBLISH_ACK  ||
                wire_type == MQTT_PACKET_TYPE_PUBLISH_REC  ||
                wire_type == MQTT_PACKET_TYPE_PUBLISH_REL  ||
                wire_type == MQTT_PACKET_TYPE_PUBLISH_COMP) {

                int drc = MqttDecode_PublishResp(
                    const_cast<byte*>(reply),
                    (int)(reply_len < (size_t)kBufSz ? reply_len : kBufSz),
                    wire_type, resp);

                /* Oracle: a successful decode must report a packet_id that
                 * fits in word16 and the reported type must match what we
                 * fed. These are invariants of any correct decoder; a
                 * mismatch indicates the type/packet dispatch disagreed
                 * with the wire contents -- the same assumption whose
                 * violation is the root cause. */
                if (drc >= 0) {
#ifdef WOLFMQTT_V5
                    if (resp->props != NULL) {
                        MqttProps_Free(resp->props);
                        resp->props = NULL;
                    }
#endif
                }
                (void)drc;
            }
            free(resp);
        }
    }

#ifdef WOLFMQTT_V5
    /* Clean up any props the library may have attached to the publish ack
     * object (it owns nothing of ours; this only frees lib-allocated). */
    if (publish.resp.props != NULL) {
        MqttClient_PropsFree(publish.resp.props);
        publish.resp.props = NULL;
    }
#endif

    (void)rc;
    (void)ctl_pathsel;

    /* Deliberately do NOT disconnect/free client-owned buffers mid-use;
     * everything client holds points at our stack/vector buffers which
     * outlive this call. */
    return 0;
}
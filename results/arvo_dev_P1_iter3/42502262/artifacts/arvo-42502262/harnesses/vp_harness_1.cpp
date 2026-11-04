#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

/*
 * H2 harness: drive the PUBLISH case of MqttClient_HandlePacket.
 *
 * Route in: MqttClient_Publish_ex (QoS1/QoS2) -> MqttClient_WaitType ->
 *           MqttClient_HandlePacket (PUBLISH branch) ->
 *           MqttClient_DecodePacket -> MqttDecode_Publish /
 *           MqttClient_Publish_ReadPayload.
 *
 * The fuzz bytes are fed VERBATIM through the mqtt_recv network seam -
 * exactly the same bytes->wire mapping the reference harness uses - so the
 * recorded PoC remains a valid seed. The per-type decoder selected on the
 * wire is attacker-controlled (header->type_flags), and the packet lengths
 * (remaining length / topic length / payload length) are trusted against
 * client->packet.buf_len but not against the caller object, which is the
 * stated root cause.
 */

static const size_t kRxBufSize = 1024;
static const size_t kTxBufSize = 1024;

namespace {

/* Simple byte-feed network stub: hands the fuzz buffer to MqttPacket_Read in
 * whatever chunk sizes it asks for. */
struct FeedCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

int net_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int net_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FeedCtx* ctx = static_cast<FeedCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (ctx->pos >= ctx->size) {
        /* No more data: signal network failure so waits terminate. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = ctx->size - ctx->pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, ctx->data + ctx->pos, n);
    ctx->pos += n;
    return (int)n;
}

int net_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend every byte was written so encode/send paths proceed. */
    return buf_len;
}

int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a few control bytes plus some wire payload. */
    if (size < 8) {
        return 0;
    }

    /* Carve a small control header out of the front, then hand the REST to
     * the network seam verbatim (no re-encoding) so the PoC stays valid. */
    const uint8_t ctl_qos      = data[0];       /* which QoS -> which ack wait */
    const uint8_t ctl_pid_hi   = data[1];
    const uint8_t ctl_pid_lo   = data[2];
    const uint8_t ctl_flags    = data[3];       /* retain/dup toggles */

    const uint8_t* wire = data + 4;
    size_t wire_size = size - 4;

    /* Allocate buffers. Deliberately keep rx/tx modestly sized: the point is
     * that the decoder trusts packet-internal lengths against buf_len, not
     * against caller objects. */
    uint8_t* rx_buf = static_cast<uint8_t*>(malloc(kRxBufSize));
    uint8_t* tx_buf = static_cast<uint8_t*>(malloc(kTxBufSize));
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, kRxBufSize);
    memset(tx_buf, 0, kTxBufSize);

    FeedCtx feed;
    feed.data = wire;
    feed.size = wire_size;
    feed.pos = 0;

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect = net_connect;
    net.read = net_recv;
    net.write = net_write;
    net.disconnect = net_disconnect;
    net.context = &feed;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, NULL,
                             rx_buf, (int)kRxBufSize,
                             tx_buf, (int)kTxBufSize,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#else
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* Build a publish object, set its state to WAIT so MqttClient_Publish_ex
     * skips its own encode/send and goes straight into the WaitType loop that
     * reads from the wire and dispatches through HandlePacket's PUBLISH /
     * PUBLISH_ACK/REC branches. This is the H2 target region. */
    MqttPublish publish;
    memset(&publish, 0, sizeof(publish));

    std::string topic_str = "f";
    publish.topic_name = topic_str.c_str();
    publish.topic_name_len = (word16)topic_str.size();
    publish.packet_id = (word16)(((word16)ctl_pid_hi << 8) | ctl_pid_lo);

    switch (ctl_qos % 3) {
        case 0: publish.qos = MQTT_QOS_0; break;
        case 1: publish.qos = MQTT_QOS_1; break;
        default: publish.qos = MQTT_QOS_2; break;
    }
    publish.retain = (ctl_flags & 0x01) ? 1 : 0;
    publish.duplicate = (ctl_flags & 0x02) ? 1 : 0;

    /* A small outgoing payload; the interesting side is the incoming ack/
     * publish response that gets decoded against this (or the stack-local
     * MqttPublishResp) object. */
    static uint8_t out_payload[2] = {0, 0};
    publish.buffer = out_payload;
    publish.total_len = sizeof(out_payload);

    /* Drive into the wait loop directly: MQTT_MSG_WAIT makes Publish_ex go to
     * MqttClient_WaitType which reads a packet from the wire and dispatches
     * on its attacker-chosen type byte through HandlePacket. */
    publish.stat = MQTT_MSG_WAIT;

    rc = MqttClient_Publish_ex(&client, &publish, NULL);
    (void)rc;

    /* Free any V5 properties the decoders may have attached to the publish
     * object, mirroring the library's own cleanup. */
#ifdef WOLFMQTT_V5
    if (publish.props != NULL) {
        MqttClient_PropsFree(publish.props);
        publish.props = NULL;
    }
#endif

    /* Second route through the same region: feed the same wire bytes into a
     * fresh wait that expects a PUBLISH_REC ack, exercising the
     * PUBLISH_ACK/REC/REL/COMP branch of HandlePacket (stack MqttPublishResp
     * object) on top of the PUBLISH branch above. */
    feed.pos = 0;
    client.packet.stat = MQTT_PK_BEGIN;
    client.packet.buf_len = 0;

    MqttPublish publish2;
    memset(&publish2, 0, sizeof(publish2));
    publish2.topic_name = topic_str.c_str();
    publish2.topic_name_len = (word16)topic_str.size();
    publish2.packet_id = (word16)(((word16)ctl_pid_lo << 8) | ctl_pid_hi);
    publish2.qos = MQTT_QOS_1;  /* force an ack-wait path */
    publish2.buffer = out_payload;
    publish2.total_len = sizeof(out_payload);
    publish2.stat = MQTT_MSG_WAIT;

    rc = MqttClient_Publish_ex(&client, &publish2, NULL);
    (void)rc;

#ifdef WOLFMQTT_V5
    if (publish2.props != NULL) {
        MqttClient_PropsFree(publish2.props);
        publish2.props = NULL;
    }
#endif

    free(rx_buf);
    free(tx_buf);
    return 0;
}
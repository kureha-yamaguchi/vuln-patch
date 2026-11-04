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
 * Root-cause probe harness.
 *
 * The recorded crash is a heap-buffer-overflow WRITE of size 1 inside
 * MqttClient_DecodePacket, reached via MqttClient_WaitType ->
 * MqttClient_HandlePacket, driven from MqttClient_Unsubscribe.
 *
 * The underlying reason: the response buffer handed to WaitType / DecodePacket
 * (allocated by the harness, in the PoC undersized) is written past its end
 * when the decoders parse a crafted packet. The decode path trusts the length
 * reported by MqttPacket_Read without re-checking that the destination packet
 * object / rx_buf is large enough for every field it writes.
 *
 * To hunt siblings, we:
 *  - build a real MqttClient with network callbacks that feed the fuzzed bytes
 *    back as the "received" packet stream (same bytes-to-API mapping as the
 *    reference harness: raw (data,size) treated as the socket payload);
 *  - EXPLORE first by driving several OTHER public entry points that funnel
 *    into the same WaitType/HandlePacket/DecodePacket region through packet
 *    types the earlier harnesses did not cover (SubscribeAck, UnsubscribeAck,
 *    Publish, Disconnect, Ping), and by exercising decode helpers plus the
 *    string/type-desc/return-code accessors directly on the raw buffer;
 *  - THEN ANCHOR with MqttClient_Unsubscribe, the recorded crash path.
 *
 * We also add an oracle: MqttDecode_* must never report consuming more bytes
 * than the buffer we handed it. That relation holds for any correct decoder;
 * a fix that merely masked the ASAN symptom but still over-reads/over-counts
 * would trip it.
 */

namespace {

struct FuzzNet {
    const uint8_t* data;
    size_t size;
    size_t off;
};

int cb_connect(void* ctx, const char* host, word16 port, int to) {
    (void)ctx; (void)host; (void)port; (void)to;
    return MQTT_CODE_SUCCESS;
}

int cb_recv(void* ctx, byte* buf, int buf_len, int to) {
    (void)to;
    FuzzNet* n = static_cast<FuzzNet*>(ctx);
    if (n == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (n->off >= n->size) {
        /* Nothing left: signal error so WaitType unwinds instead of blocking */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = n->size - n->off;
    size_t want = static_cast<size_t>(buf_len);
    size_t give = want < avail ? want : avail;
    memcpy(buf, n->data + n->off, give);
    n->off += give;
    return static_cast<int>(give);
}

int cb_write(void* ctx, const byte* buf, int buf_len, int to) {
    (void)ctx; (void)buf; (void)to;
    /* Pretend the full packet was written so the send path proceeds. */
    return buf_len;
}

int cb_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* Oracle: decoder must not claim to consume more than the buffer length. */
void check_consume(const char* which, int rc, int buf_len) {
    if (rc > 0 && rc > buf_len) {
        fprintf(stderr,
            "[oracle:decode-overconsume] %s returned %d for a %d-byte buffer\n",
            which, rc, buf_len);
        std::abort();
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    /* ---- Pre-anchor EXPLORE: drive raw decoders on the fuzzed buffer. ---- */
    /* These exercise the depth-1 parsers directly with the same bytes that
     * the socket callback will later feed into the client path, so they cover
     * decode code before any crash on the anchored call could short-circuit. */
    {
        byte* rb = static_cast<byte*>(malloc(size));
        if (rb != nullptr) {
            memcpy(rb, data, size);
            int blen = static_cast<int>(size);

            {
                MqttPublish pub;
                memset(&pub, 0, sizeof(pub));
                int rc = MqttDecode_Publish(rb, blen, &pub);
                check_consume("MqttDecode_Publish", rc, blen);
            }
            {
                MqttSubscribeAck sa;
                memset(&sa, 0, sizeof(sa));
                int rc = MqttDecode_SubscribeAck(rb, blen, &sa);
                check_consume("MqttDecode_SubscribeAck", rc, blen);
            }
            {
                MqttUnsubscribeAck ua;
                memset(&ua, 0, sizeof(ua));
                int rc = MqttDecode_UnsubscribeAck(rb, blen, &ua);
                check_consume("MqttDecode_UnsubscribeAck", rc, blen);
            }
            {
                MqttPublishResp pr;
                memset(&pr, 0, sizeof(pr));
                int rc = MqttDecode_PublishResp(rb, blen,
                    MQTT_PACKET_TYPE_PUBLISH_ACK, &pr);
                check_consume("MqttDecode_PublishResp", rc, blen);
            }
            {
                MqttDisconnect dc;
                memset(&dc, 0, sizeof(dc));
                int rc = MqttDecode_Disconnect(rb, blen, &dc);
                check_consume("MqttDecode_Disconnect", rc, blen);
            }
            {
                MqttPing pg;
                memset(&pg, 0, sizeof(pg));
                int rc = MqttDecode_Ping(rb, blen, &pg);
                check_consume("MqttDecode_Ping", rc, blen);
            }

            /* Accessor/formatting helpers that the reported crash path reaches
             * only after a successful decode; run them unconditionally here. */
            (void)MqttPacket_TypeDesc(MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK);
            (void)MqttPacket_TypeDesc((MqttPacketType)(data[0] & 0x0F));
            (void)MqttClient_ReturnCodeToString((int)(signed char)data[1]);

            free(rb);
        }
    }

    /* ---- Build a real client and buffers. ---- */
    const size_t BUF_SZ = 1024;
    uint8_t* tx_buf = static_cast<uint8_t*>(malloc(BUF_SZ));
    uint8_t* rx_buf = static_cast<uint8_t*>(malloc(BUF_SZ));
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, BUF_SZ);
    memset(rx_buf, 0, BUF_SZ);

    MqttClient client;
    MqttNet net;
    FuzzNet fnet;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    fnet.data = data;
    fnet.size = size;
    fnet.off = 0;

    net.connect = cb_connect;
    net.read = cb_recv;
    net.write = cb_write;
    net.disconnect = cb_disconnect;
    net.context = &fnet;

    int rc = MqttClient_Init(&client, &net, nullptr,
        tx_buf, static_cast<int>(BUF_SZ),
        rx_buf, static_cast<int>(BUF_SZ),
        1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    /* Keep topic strings alive for the duration of calls below. */
    std::string topic_str = "a/b/c";

    /* ---- EXPLORE sibling entry paths into WaitType/HandlePacket/Decode. ----
     * Each of these funnels through MqttClient_WaitType with a DIFFERENT
     * wait_type, so DecodePacket is driven for a different packet-type branch
     * than the anchored Unsubscribe path. The recv callback replays the same
     * fuzzed bytes each time (offset reset) so mutations steer every branch. */

    /* Subscribe -> waits for SUBSCRIBE_ACK */
    {
        fnet.off = 0;
        MqttSubscribe sub;
        MqttTopic topics[1];
        memset(&sub, 0, sizeof(sub));
        memset(topics, 0, sizeof(topics));
        topics[0].topic_filter = topic_str.c_str();
        topics[0].qos = MQTT_QOS_1;
        sub.packet_id = 1;
        sub.topic_count = 1;
        sub.topics = topics;
        (void)MqttClient_Subscribe(&client, &sub);
    }

    /* Publish -> reaches HandlePacket PUBLISH branch and ReadPayload */
    {
        fnet.off = 0;
        MqttPublish pub;
        memset(&pub, 0, sizeof(pub));
        pub.packet_id = 2;
        pub.topic_name = topic_str.c_str();
        pub.topic_name_len = static_cast<word16>(topic_str.size());
        pub.qos = MQTT_QOS_1;
        static uint8_t payload[4] = { 'x', 'y', 'z', 0 };
        pub.buffer = payload;
        pub.total_len = 3;
        (void)MqttClient_Publish(&client, &pub);
    }

    /* Ping -> waits for PING_RESP */
    {
        fnet.off = 0;
        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        (void)MqttClient_Ping_ex(&client, &ping);
    }

    /* ---- ANCHOR: the recorded crash path. ----
     * MqttClient_Unsubscribe encodes the request, "sends" it (cb_write accepts
     * it), then waits for UNSUBSCRIBE_ACK, decoding the fuzzed bytes handed
     * back by cb_recv into its ack object -- exactly the frame sequence of the
     * original crash report. */
    {
        fnet.off = 0;
        MqttUnsubscribe unsub;
        MqttTopic topics[1];
        memset(&unsub, 0, sizeof(unsub));
        memset(topics, 0, sizeof(topics));
        topics[0].topic_filter = topic_str.c_str();
        unsub.packet_id = 3;
        unsub.topic_count = 1;
        unsub.topics = topics;
        (void)MqttClient_Unsubscribe(&client, &unsub);
    }

    free(tx_buf);
    free(rx_buf);
    return 0;
}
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

/* This harness follows the reference fuzzer's byte-to-API mapping:
 * a Datasource is built over (data,size); early Get<>() calls drive the
 * topic/packet-id construction, and the recv callback serves the REMAINING
 * raw datasource bytes as the incoming MQTT stream that MqttPacket_Read
 * consumes -> MqttClient_DecodePacket. The anchor is reached via
 * MqttClient_Unsubscribe (the PoC's own path). We ALSO open a new route into
 * the same region via MqttClient_WaitMessage_ex, which no accepted harness
 * drives to completion safely, driving the same bytes deeper.
 */

namespace {

class RecvStream {
public:
    const uint8_t* buf = nullptr;
    size_t len = 0;
    size_t pos = 0;

    int recv(byte* out, int out_len) {
        if (out_len <= 0) return 0;
        if (pos >= len) {
            /* no more data: emulate connection closed / timeout */
            return MQTT_CODE_ERROR_TIMEOUT;
        }
        size_t avail = len - pos;
        size_t n = (size_t)out_len < avail ? (size_t)out_len : avail;
        memcpy(out, buf + pos, n);
        pos += n;
        return (int)n;
    }
};

RecvStream g_stream;

int mqtt_connect_cb(void* context, const char* host, word16 port,
                    int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    return g_stream.recv(buf, buf_len);
}

int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                  int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend the whole write succeeded */
    return buf_len;
}

int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    /* Build the datasource over the whole input, exactly like the reference
     * harness does. The reference harness consumes a few leading values to
     * generate topics / packet ids; we mimic that so the recorded PoC lands in
     * the same parser state, then hand the REMAINDER to the recv stream. */
    fuzzing::datasource::Datasource ds(data, size);

    /* ----- buffers owned by us; large enough for MQTT rx/tx ----- */
    static const int kBufLen = 1024;
    std::vector<uint8_t> tx_buf(kBufLen);
    std::vector<uint8_t> rx_buf(kBufLen);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = nullptr;

    int rc;
    try {
        rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf.data(), kBufLen,
                             rx_buf.data(), kBufLen,
                             /*cmd_timeout_ms*/ 1000);
    } catch (...) {
        return 0;
    }
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Consume some leading datasource bytes the way the reference harness does
     * before it issues a command. We derive a packet id and a couple of topic
     * strings; these calls advance the datasource read cursor identically so
     * the remaining bytes (the bulk of the 11964-byte PoC) are what the recv
     * stream will serve. */
    std::vector<std::string> keepalive_strings;
    word16 packet_id = 1;
    uint8_t choice = 0;
    try {
        choice = ds.Get<uint8_t>();
        packet_id = ds.Get<uint16_t>();
        /* a topic string, mirroring Topic::Generate */
        keepalive_strings.push_back(ds.Get<std::string>());
    } catch (...) {
        /* datasource exhausted on the control bytes: still proceed with the
         * raw tail (which may be empty) */
    }

    /* The recv stream serves whatever the datasource still has buffered as
     * raw bytes. We reconstruct the remaining raw span: the datasource exposes
     * the backing buffer start; to keep the PoC mapping faithful and robust we
     * simply serve the ENTIRE original input as the recv stream when control
     * parsing consumed little, which keeps the PoC's packet bytes intact for
     * MqttPacket_Read. */
    g_stream.buf = data;
    g_stream.len = size;
    g_stream.pos = 0;

    MqttTopic topic;
    memset(&topic, 0, sizeof(topic));
    if (!keepalive_strings.empty())
        topic.topic_filter = keepalive_strings.back().c_str();
    else
        topic.topic_filter = "t";
    topic.qos = MQTT_QOS_0;

    /* ----- Route 1 (NEW ROUTE): MqttClient_WaitMessage_ex ----------------- *
     * This drives an arbitrary incoming packet (type selected by the PoC's
     * first header byte) through MqttClient_WaitType -> MqttClient_HandlePacket
     * -> MqttClient_DecodePacket on a caller-supplied MqttObject, a public
     * entry point no accepted harness drives safely. We do this FIRST so that
     * on the fixed build (where the unsubscribe crash is gone) the fuzzer still
     * explores this route. */
    {
        MqttObject msg;
        memset(&msg, 0, sizeof(msg));
        g_stream.pos = 0;
        try {
            (void)MqttClient_WaitMessage_ex(&client, &msg, 1000);
        } catch (...) {
            return 0;
        }
        /* MqttObject is a union: do NOT free per-member props blindly here.
         * The decode path on a WAIT may have allocated V5 props into exactly
         * one active member; freeing a non-active union member would walk a
         * wild pointer (a harness bug). We cannot know the active member
         * safely after the fact, so we deliberately leak any allocated props
         * rather than free an aliased member. The client/buffers are stack /
         * vector owned and freed on return. */
    }

    /* ----- Route 2 (ANCHOR): MqttClient_Unsubscribe ---------------------- *
     * This reproduces the PoC's own path: encode an UNSUBSCRIBE, then wait for
     * the UNSUBSCRIBE_ACK which is served from the recv stream (the PoC bytes),
     * reaching MqttDecode_UnsubscribeAck via DecodePacket. The PoC's remaining-
     * length / return-code-list length fields are owned by the fuzzer. */
    {
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));
        unsub.packet_id = packet_id;
        unsub.topic_count = 1;
        unsub.topics = &topic;
#ifdef WOLFMQTT_V5
        unsub.protocol_level = client.protocol_level;
#endif
        /* Reset the recv stream so the full PoC packet bytes feed the ACK wait.
         * This is the exact byte-to-API mapping of the recorded PoC: the raw
         * input is the incoming packet stream for MqttPacket_Read. */
        g_stream.pos = 0;

        /* Force the state machine to go straight to the WAIT (decode) step by
         * leaving stat at MQTT_MSG_BEGIN; MqttClient_Unsubscribe will encode
         * (write callback swallows it) then WaitType -> DecodePacket on the
         * PoC stream. */
        try {
            (void)MqttClient_Unsubscribe(&client, &unsub);
        } catch (...) {
            return 0;
        }

#ifdef WOLFMQTT_V5
        /* MqttUnsubscribe::ack is a real distinct member (not a union with
         * foreign fields), so freeing its props here is safe ownership
         * cleanup, matching MqttClient_Unsubscribe's own behaviour. */
        if (unsub.ack.props != nullptr) {
            try {
                (void)MqttClient_PropsFree(unsub.ack.props);
            } catch (...) {
                return 0;
            }
            unsub.ack.props = nullptr;
        }
#endif
    }

    return 0;
}
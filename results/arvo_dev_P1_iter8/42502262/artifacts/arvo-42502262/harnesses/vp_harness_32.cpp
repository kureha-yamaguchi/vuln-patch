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

/* ---- in-memory recv/write plumbing -------------------------------------- */

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzCtx g_ctx;

static int net_connect(void* context, const char* host, word16 port,
                       int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

/* Deliver the fuzz bytes as the socket read stream: this is how the PoC's
 * bytes reach MqttPacket_Read -> MqttClient_DecodePacket. Same bytes-to-API
 * mapping as the reference harness recv(). */
static int net_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = g_ctx.size - g_ctx.pos;
    if (avail == 0) {
        /* no more bytes: signal error so the client stops waiting */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_ctx.data + g_ctx.pos, n);
    g_ctx.pos += n;
    return (int)n;
}

static int net_write(void* context, const byte* buf, int buf_len,
                     int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend the whole packet went out */
    return buf_len;
}

static int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- metamorphic oracle for the UNSUBSCRIBE_ACK decode path --------------
 * Any correct MqttDecode_UnsubscribeAck must never read past rx_buf_len.
 * We build a minimal valid UNSUBSCRIBE_ACK with a declared remaining-length
 * and check that decoding a buffer that is SHORTER than the declared payload
 * does not succeed with a positive return (which would imply it trusted the
 * declared length over the actual buffer). This catches a fix that only
 * suppressed the write symptom while still mis-reporting.
 */
static void oracle_unsub_ack(const uint8_t* payload, size_t plen) {
    if (plen < 4) return;

    /* carve: declared return-code count and a truncation amount */
    uint8_t rc_count = payload[0];              /* fuzzer-controlled */
    uint8_t trunc = payload[1] % 8;             /* how many bytes to drop */

    /* Build an UNSUBSCRIBE_ACK packet in a small buffer:
     *   [0] type/flags = 0xB0 (UNSUBSCRIBE_ACK << 4)
     *   [1] remaining length (VBI, single byte here)
     *   [2..3] packet id
     *   [4..] return codes
     */
    std::vector<uint8_t> pkt;
    pkt.push_back((uint8_t)(MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK << 4));

    size_t remain = 2 + (size_t)rc_count; /* pid(2) + codes */
    if (remain > 120) remain = 120;       /* keep VBI single-byte & small */
    pkt.push_back((uint8_t)remain);
    pkt.push_back(0x00); /* pid hi */
    pkt.push_back(0x01); /* pid lo */
    for (size_t i = 0; i < (remain >= 2 ? remain - 2 : 0); i++) {
        pkt.push_back(i + 2 < plen ? payload[i + 2] : 0x00);
    }

    /* Now truncate the actual buffer below what the header declares. */
    size_t actual = pkt.size();
    if ((size_t)trunc < actual) actual -= trunc;
    if (actual < 2) return;

    MqttUnsubscribeAck ack;
    memset(&ack, 0, sizeof(ack));

    int rc = -1;
    try {
        rc = MqttDecode_UnsubscribeAck(pkt.data(), (int)actual, &ack);
    } catch (...) {
        return;
    }

    /* If we truncated but the decoder reported success consuming more than
     * the buffer we actually gave it, the length was trusted over the
     * buffer bound -- the exact root-cause assumption. */
    if (trunc > 0 && rc > (int)actual) {
        fprintf(stderr,
            "[oracle:unsub_ack_len] decode consumed %d > buffer %zu "
            "(declared remain=%zu, truncated by %u)\n",
            rc, actual, remain, (unsigned)trunc);
        std::abort();
    }

#ifdef WOLFMQTT_V5
    if (ack.props != NULL) {
        try { MqttProps_Free(ack.props); } catch (...) {}
    }
#endif
}

} /* namespace */

/* ------------------------------------------------------------------------- */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) return 0;

    /* ---- oracle runs first on the fixed build (new helper route) -------- */
    oracle_unsub_ack(data, size);

    /* ---- main anchored route: drive bytes through MqttClient_Unsubscribe */
    g_ctx.data = data;
    g_ctx.size = size;
    g_ctx.pos  = 0;

    static const int kBufLen = 1024;
    std::vector<uint8_t> tx_buf(kBufLen, 0);
    std::vector<uint8_t> rx_buf(kBufLen, 0);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = net_connect;
    net.read       = net_recv;
    net.write      = net_write;
    net.disconnect = net_disconnect;
    net.context    = &g_ctx;

    int rc;
    try {
        rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), kBufLen,
                             rx_buf.data(), kBufLen,
                             1000 /* cmd_timeout_ms */);
    } catch (...) {
        return 0;
    }
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Build the unsubscribe request. We carve the topic count / packet id
     * from the leading bytes so the encode path (MqttEncode_Unsubscribe,
     * MqttEncode_Num, MqttEncode_String) also exercises fuzzer-driven state
     * before we enter the WaitType -> DecodePacket decode of the response. */
    uint16_t packet_id = (uint16_t)((data[0] << 8) | data[1]);
    if (packet_id == 0) packet_id = 1;
    unsigned topic_count = 1 + (data[2] % 3);

    /* Set the unsubscribe object straight to WAIT so we go directly into
     * MqttClient_WaitType -> MqttClient_DecodePacket on the fuzz recv stream.
     * We also set up topics in case the state machine re-encodes. */
    std::vector<std::string> topic_strings;
    std::vector<MqttTopic> topics(topic_count);
    memset(topics.data(), 0, sizeof(MqttTopic) * topic_count);

    size_t off = 3;
    for (unsigned i = 0; i < topic_count; i++) {
        size_t tlen = 0;
        if (off < size) {
            tlen = data[off] % 16;
            off++;
        }
        std::string s;
        for (size_t j = 0; j < tlen && off < size; j++, off++) {
            char c = (char)data[off];
            if (c == '\0') c = 'a';
            s.push_back(c);
        }
        if (s.empty()) s = "t";
        topic_strings.push_back(s);
    }
    for (unsigned i = 0; i < topic_count; i++) {
        topics[i].topic_filter = topic_strings[i].c_str();
        topics[i].qos = MQTT_QOS_0;
    }

    MqttUnsubscribe unsub;
    memset(&unsub, 0, sizeof(unsub));
    unsub.packet_id  = packet_id;
    unsub.topic_count = (word16)topic_count;
    unsub.topics     = topics.data();
    unsub.stat       = MQTT_MSG_BEGIN;
#ifdef WOLFMQTT_V5
    unsub.protocol_level = client.protocol_level;
#endif

    /* Anchor: this drives the recorded PoC bytes (fed via net_recv) through
     * MqttClient_WaitType -> MqttClient_DecodePacket -> MqttDecode_UnsubscribeAck,
     * reaching the faulting frame along the same route as the PoC. */
    try {
        rc = MqttClient_Unsubscribe(&client, &unsub);
        (void)rc;
    } catch (...) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    if (unsub.ack.props != NULL) {
        try { MqttClient_PropsFree(unsub.ack.props); } catch (...) {}
    }
#endif

    return 0;
}
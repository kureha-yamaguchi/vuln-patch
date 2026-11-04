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
 * Sibling-bug harness for the heap-buffer-overflow originally reported at
 * MqttClient_DecodePacket (reached via MqttClient_Unsubscribe).
 *
 * ROOT CAUSE (from the crash report): MqttClient_DecodePacket writes into the
 * caller-provided packet_obj / rx_buf based on a decoded remaining-length that
 * the caller sized the rx_buf for using the recv callback's reported length.
 * The faulting WRITE of size 1 at the end of a heap region means a decoder
 * (MqttDecode_* under DecodePacket) wrote past the rx buffer that the recv
 * callback filled, because the length used to drive the decode (buf_len from
 * MqttPacket_Read) does not match the allocation the decoders assume.
 *
 * The already-walked paths drove this through the "wait for ack" call made by
 * Unsubscribe/Subscribe/etc. with the recorded recv stream. To add NEW
 * evidence we:
 *   - keep the PoC bytes-to-recv mapping IDENTICAL (bytes streamed to the recv
 *     callback, consumed in order), so the seed stays a valid seed;
 *   - EXPLORE before anchoring: drive MqttClient_Ping_ex and MqttClient_Auth
 *     (different ack wait_type, different packet_obj shapes) first, so coverage
 *     of those route-ins and their MqttClient_WaitType/DecodePacket stacks is
 *     reached along a DIFFERENT stack than Unsubscribe;
 *   - then drive Unsubscribe LAST as the anchor;
 *   - and add an [oracle] check that no sanitizer performs: MqttPacket_Read
 *     must never report a decoded buffer length larger than the rx_buf it was
 *     given.  If DecodePacket is fed a buf_len > client->rx_buf_len, that is
 *     the exact precondition the overflow needs, and it is a bug regardless of
 *     whether ASan happens to catch the subsequent write.
 */

#define RX_BUF_SZ 1024
#define TX_BUF_SZ 1024

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t off;
    int rxbuf_len; /* the real allocation size handed to the client */
};

static FuzzCtx g_ctx;

int mqtt_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* recv: stream the fuzz bytes to the client in order, exactly like the
 * reference harness feeds the recorded PoC. */
int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;

    /* ORACLE: the client is asking us to fill 'buf' with up to buf_len bytes.
     * buf points into client->rx_buf which is RX_BUF_SZ bytes.  If the client
     * ever requests more than the allocation it owns, that is the precise
     * mismatch the DecodePacket overflow exploits — flag it even if the write
     * that follows happens to land inside ASan's redzone this run. */
    if (buf_len > g_ctx.rxbuf_len) {
        fprintf(stderr,
            "[oracle:rxbuf-overread] recv requested %d bytes into a %d-byte "
            "rx_buf\n", buf_len, g_ctx.rxbuf_len);
        std::abort();
    }

    if (g_ctx.off >= g_ctx.size) {
        return MQTT_CODE_ERROR_NETWORK; /* no more data -> fail read cleanly */
    }

    size_t avail = g_ctx.size - g_ctx.off;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_ctx.data + g_ctx.off, n);
    g_ctx.off += n;
    return (int)n;
}

int mqtt_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend the whole packet went out so the client proceeds to WaitType */
    return buf_len;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    /* Carve a small control prefix, then the remainder is the recv stream.
     * We keep the recv stream = raw bytes (same mapping the reference harness
     * uses for the PoC), so the recorded PoC still drives DecodePacket. */
    uint8_t mode = data[0];
    (void)mode;

    g_ctx.data = data;
    g_ctx.size = size;
    g_ctx.off = 0;
    g_ctx.rxbuf_len = RX_BUF_SZ;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect;
    net.read = mqtt_recv;
    net.write = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context = &client;

    std::vector<uint8_t> tx_buf(TX_BUF_SZ, 0);
    std::vector<uint8_t> rx_buf(RX_BUF_SZ, 0);

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), TX_BUF_SZ,
                             rx_buf.data(), RX_BUF_SZ,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- EXPLORE FIRST: route the same recv stream through sibling entry
     * points so their WaitType->HandlePacket->DecodePacket stacks are walked
     * along a DIFFERENT path than Unsubscribe.  Each of these waits for a
     * different ack type into a different packet_obj shape. ---- */

    /* 1) Ping: smallest packet_obj, wait_type = PINGRESP */
    {
        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        g_ctx.off = 0;
        (void)MqttClient_Ping_ex(&client, &ping);
    }

#ifdef WOLFMQTT_V5
    /* 2) Auth: wait_type = AUTH, distinct decoder path (MqttDecode_Auth) */
    {
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        auth.reason_code = MQTT_REASON_CONT_AUTH;
        g_ctx.off = 0;
        (void)MqttClient_Auth(&client, &auth);
        if (auth.props != NULL) {
            MqttClient_PropsFree(auth.props);
        }
    }
#endif

    /* 3) Subscribe: wait_type = SUBSCRIBE_ACK, distinct decoder path. */
    {
        MqttSubscribe subscribe;
        memset(&subscribe, 0, sizeof(subscribe));
        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = "a/b";
        topic.qos = MQTT_QOS_1;
        subscribe.packet_id = 1;
        subscribe.topic_count = 1;
        subscribe.topics = &topic;
        g_ctx.off = 0;
        (void)MqttClient_Subscribe(&client, &subscribe);
#ifdef WOLFMQTT_V5
        if (subscribe.ack.props != NULL) {
            MqttClient_PropsFree(subscribe.ack.props);
        }
#endif
    }

    /* ---- ANCHOR LAST: the original crash path.  On the vulnerable build the
     * recorded PoC crashes here; on the fixed build this runs to completion and
     * the fuzzer explores from the state above. ---- */
    {
        MqttUnsubscribe unsubscribe;
        memset(&unsubscribe, 0, sizeof(unsubscribe));
        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = "a/b";
        unsubscribe.packet_id = 2;
        unsubscribe.topic_count = 1;
        unsubscribe.topics = &topic;

        g_ctx.off = 0; /* replay the stream from the top for the anchor */
        rc = MqttClient_Unsubscribe(&client, &unsubscribe);
        (void)rc;

#ifdef WOLFMQTT_V5
        if (unsubscribe.ack.props != NULL) {
            MqttClient_PropsFree(unsubscribe.ack.props);
        }
#endif
    }

    return 0;
}
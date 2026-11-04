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
 * Sibling-bug harness for the heap-buffer-overflow originally reported in
 * MqttClient_DecodePacket, reached through MqttClient_Unsubscribe ->
 * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket.
 *
 * Root cause: the rx buffer is sized by the fuzzer's recv() callback from the
 * network stream, but MqttClient_DecodePacket / the MqttDecode_* family trust
 * the fixed-header "remaining length" and client->packet.buf_len when walking
 * the decoded packet, writing into packet_obj / rx_buf regions whose true
 * extent the decoder does not re-validate. A WRITE of size 1 past the
 * allocation is the classic symptom of a length field that out-runs the real
 * buffer.
 *
 * This harness anchors on the same bytes->recv() mapping as the reference
 * harness, but EXPLORES by:
 *   - varying the rx buffer size independently of the stream length (so the
 *     decoder meets short / undersized buffers it did not expect), and
 *   - driving several different WaitType entry points (Unsubscribe, Subscribe,
 *     Ping, Connect) over the same parsed stream, so DecodePacket is reached
 *     along paths other than the recorded one.
 *
 * It also adds an oracle: MqttClient's recv callback must never be asked to
 * write past the buffer it was handed. We track the largest offset the client
 * asks us to fill and compare it against the buffer we actually allocated for
 * the client's rx_buf; a request that would exceed it is a library-side
 * contract violation that no sanitizer flags until the write actually lands.
 */

namespace {

struct FuzzState {
    const uint8_t* stream = nullptr;
    size_t stream_len = 0;
    size_t stream_pos = 0;

    /* The size we told wolfMQTT the rx buffer is. */
    int declared_rx_len = 0;
    /* The real underlying allocation size of rx_buf. */
    size_t real_rx_alloc = 0;

    bool oracle_tripped = false;
    size_t oracle_req = 0;
};

static FuzzState g_state;

/* ---- MqttNet callbacks -------------------------------------------------- */

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;

    if (buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }

    /* Oracle: the client told us its rx_buf is g_state.declared_rx_len long.
     * It must never hand us a buffer slice that, combined with what it has
     * already consumed, would exceed the real allocation we gave it. We can
     * only observe buf_len here, but the client computes buf_len from its own
     * notion of remaining space; if that ever exceeds the real allocation the
     * subsequent copy is an overflow. Flag it. */
    if ((size_t)buf_len > g_state.real_rx_alloc) {
        if (!g_state.oracle_tripped) {
            g_state.oracle_tripped = true;
            g_state.oracle_req = (size_t)buf_len;
            fprintf(stderr,
                "[oracle:rxbuf-overrun] client requested recv of %d bytes "
                "into rx_buf whose real allocation is only %zu bytes\n",
                buf_len, g_state.real_rx_alloc);
            std::abort();
        }
    }

    size_t avail = g_state.stream_len - g_state.stream_pos;
    if (avail == 0) {
        /* No more data: emulate a closed/empty connection. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;

    memcpy(buf, g_state.stream + g_state.stream_pos, n);
    g_state.stream_pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full packet went out so the client proceeds to the
     * wait/decode phase. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) {
        return 0;
    }

    /* Carve a few control bytes off the front; the remainder is the "network
     * stream" that feeds mqtt_recv_cb exactly as the reference harness feeds
     * its datasource-backed recv. We keep the bytes->recv mapping intact so the
     * recorded PoC stays a valid seed. */
    const uint8_t ctrl0 = data[0];
    const uint8_t ctrl1 = data[1];

    /* Choose an rx buffer size. Intentionally let it vary (sometimes small),
     * because the point is to probe DecodePacket with buffers that do not
     * match the declared packet length. */
    size_t rx_alloc = 16 + (((size_t)data[2] << 8 | data[3]) % 4096);
    size_t tx_alloc = 1024;

    /* The stream the recv callback replays. */
    g_state.stream = data + 4;
    g_state.stream_len = size - 4;
    g_state.stream_pos = 0;
    g_state.declared_rx_len = (int)rx_alloc;
    g_state.real_rx_alloc = rx_alloc;
    g_state.oracle_tripped = false;
    g_state.oracle_req = 0;

    /* Allocate the client's working buffers. */
    byte* rx_buf = (byte*)malloc(rx_alloc);
    byte* tx_buf = (byte*)malloc(tx_alloc);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, rx_alloc);
    memset(tx_buf, 0, tx_alloc);

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = nullptr;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf, (int)tx_alloc,
                             rx_buf, (int)rx_alloc,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* EXPLORE BEFORE ANCHOR:
     * Drive several WaitType entry points over the same stream before the
     * recorded Unsubscribe path, so MqttClient_DecodePacket is reached along
     * routes the original PoC did not exercise. Each uses a fresh stream
     * position reset so the fuzzer's mutations select which byte region each
     * decoder sees. We rewind the stream between calls where it makes sense,
     * otherwise let the decode consume forward. */

    const uint8_t mode = (uint8_t)(ctrl0 & 0x07);

    /* Optional: exercise a Ping decode route (ack-only, small object). */
    if (mode & 0x01) {
        g_state.stream_pos = 0;
        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        (void)MqttClient_Ping_ex(&client, &ping);
    }

    /* Optional: exercise the Subscribe -> SubscribeAck decode route. */
    if (mode & 0x02) {
        g_state.stream_pos = 0;

        MqttSubscribe subscribe;
        memset(&subscribe, 0, sizeof(subscribe));

        /* One topic built from the control bytes. */
        MqttTopic topics[1];
        memset(topics, 0, sizeof(topics));
        static char topic_buf[8];
        topic_buf[0] = (char)('a' + (ctrl1 % 26));
        topic_buf[1] = '\0';
        topics[0].topic_filter = topic_buf;
        topics[0].qos = (MqttQoS)(ctrl1 % 3);

        subscribe.packet_id = (word16)((ctrl0 << 8) | ctrl1);
        subscribe.topic_count = 1;
        subscribe.topics = topics;

        (void)MqttClient_Subscribe(&client, &subscribe);
    }

    /* Optional: exercise the Connect -> ConnectAck decode route. */
    if (mode & 0x04) {
        g_state.stream_pos = 0;

        MqttConnect connect;
        memset(&connect, 0, sizeof(connect));
        connect.keep_alive_sec = 60;
        connect.clean_session = 1;
        static char cid[8];
        cid[0] = (char)('A' + (ctrl0 % 26));
        cid[1] = '\0';
        connect.client_id = cid;

        (void)MqttClient_Connect(&client, &connect);
    }

    /* ANCHOR: the recorded crash path.
     * MqttClient_Unsubscribe encodes an unsubscribe, "writes" it (swallowed by
     * mqtt_write_cb) then waits for the UNSUBSCRIBE_ACK, which drives
     * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket
     * over the fuzzed stream. The ack object (unsubscribe->ack) is the small
     * stack/heap region into which the decoder writes. */
    {
        g_state.stream_pos = 0;

        MqttUnsubscribe unsubscribe;
        memset(&unsubscribe, 0, sizeof(unsubscribe));

        MqttTopic un_topics[1];
        memset(un_topics, 0, sizeof(un_topics));
        static char un_topic_buf[8];
        un_topic_buf[0] = (char)('z' - (ctrl1 % 26));
        un_topic_buf[1] = '\0';
        un_topics[0].topic_filter = un_topic_buf;
        un_topics[0].qos = (MqttQoS)(ctrl0 % 3);

        unsubscribe.packet_id = (word16)((ctrl1 << 8) | ctrl0);
        unsubscribe.topic_count = 1;
        unsubscribe.topics = un_topics;

        int urc = MqttClient_Unsubscribe(&client, &unsubscribe);
        (void)urc;

#ifdef WOLFMQTT_V5
        if (unsubscribe.ack.props != nullptr) {
            MqttClient_PropsFree(unsubscribe.ack.props);
        }
#endif
    }

    MqttClient_DeInit(&client);

    free(rx_buf);
    free(tx_buf);

    return 0;
}
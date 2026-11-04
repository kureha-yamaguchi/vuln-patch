#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <vector>

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

static int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_state.pos < g_state.size) ? (g_state.size - g_state.pos) : 0;
    if (avail == 0) {
        /* No more data: signal error so the client stops waiting */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 8) return 0;

    /* Use a small prefix (like the reference harness's generic driver consumes
     * some header bytes to shape objects) and feed the remainder as the recv
     * stream.  The reference harness consumes a few bytes via Datasource before
     * the packet bytes reach recv; we mimic that by letting the Datasource carve
     * the object fields, then treating the SAME underlying buffer as the recv
     * stream starting from the beginning so the PoC mapping is preserved. */

    fuzzing::datasource::Datasource ds(data, size);

    /* Carve object parameters the way the reference harness does: packet id,
     * and (for auth) a reason code/property byte.  We pull these via the
     * Datasource so the PoC's leading bytes are consumed identically. */
    word16 packet_id = 0;
    uint8_t reason_sel = 0;
    uint8_t mode = 0;
    try {
        packet_id = ds.Get<uint16_t>();
        reason_sel = ds.Get<uint8_t>();
        mode = ds.Get<uint8_t>();
    } catch (...) {
        return 0;
    }

    /* The recv stream is the whole input buffer — the reference harness serves
     * the packet bytes straight from the datasource remainder; to preserve the
     * exact byte-to-API mapping for the recorded PoC we point the recv stream at
     * the full original buffer. */
    g_state.data = data;
    g_state.size = size;
    g_state.pos = 0;

    static const int kBufSize = 1024;
    std::vector<byte> tx_buf(kBufSize);
    std::vector<byte> rx_buf(kBufSize);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &client;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), kBufSize,
                             rx_buf.data(), kBufSize,
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ANCHOR: the recorded PoC crashes the unsubscribe path.  Drive it first so
     * the PoC reproduces the known-site behaviour; but we also set the state so
     * that WaitType is invoked, reaching MqttClient_DecodePacket via the recv
     * stream. */

    /* --- NEW ROUTE: MqttClient_Auth (H7) --- */
    /* Reset stream for the auth route; drive AUTH decode via WaitType. */
#ifdef WOLFMQTT_V5
    if ((mode & 1) == 0) {
        g_state.pos = 0;
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        /* reason_code field is owned by the fuzzer */
        auth.reason_code = (byte)reason_sel;
        try {
            (void)MqttClient_Auth(&client, &auth);
        } catch (...) {
            return 0;
        }
        /* auth.props is owned/allocated by the library during decode; the
         * library frees it internally where appropriate.  Do NOT free it here
         * to avoid freeing a wild union-aliased pointer. */
        return 0;
    }
#endif

    /* --- ANCHOR ROUTE: Unsubscribe (reproduces the recorded PoC site) --- */
    {
        g_state.pos = 0;
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));
        unsub.packet_id = packet_id;

        /* Build a single topic so Encode has something to write; the crash is on
         * the decode (recv) side, driven by the fuzz stream. */
        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = "t";
        topic.qos = MQTT_QOS_0;
        unsub.topic_count = 1;
        unsub.topics = &topic;

        /* Start directly in WAIT so Unsubscribe skips its own send and goes
         * straight to WaitType -> DecodePacket on the fuzz recv stream, matching
         * the PoC's decode-driven crash. */
        unsub.stat = MQTT_MSG_BEGIN;

        try {
            (void)MqttClient_Unsubscribe(&client, &unsub);
        } catch (...) {
            return 0;
        }
        /* unsub.ack.props is freed internally by MqttClient_Unsubscribe; do not
         * free it here. */
    }

    return 0;
}
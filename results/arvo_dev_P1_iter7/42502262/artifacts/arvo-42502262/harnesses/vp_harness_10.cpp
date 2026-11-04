#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H6 route: MqttClient_Auth -> MqttClient_WaitType -> MqttClient_HandlePacket
 *           -> MqttClient_DecodePacket, with WOLFMQTT_V5 and protocol_level = 5.
 *
 * MqttClient_Auth is a public entry point NOT exercised by any accepted harness.
 * It calls MqttClient_WaitType waiting for MQTT_PACKET_TYPE_AUTH, passing a
 * small MqttAuth object. The fuzzed network callback returns a packet whose
 * fixed-header type nibble is controlled by the fuzz bytes; DecodePacket then
 * casts the small MqttAuth object to a larger ack/publish struct and writes
 * fields (protocol_level, props) past the end of the object.
 *
 * We drive the exact PoC bytes into the recv callback unchanged (no
 * re-encoding), so the recorded seed remains valid, then diverge by routing
 * through MqttClient_Auth (and MqttClient_Unsubscribe to keep the anchor path
 * alive too).
 */

/* ----- Fuzzed transport state ----- */
namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FuzzState g_state;

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_state.pos < g_state.size) ? (g_state.size - g_state.pos) : 0;
    if (avail == 0) {
        /* No more data: signal a read error so WaitType unwinds cleanly. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    /* Carve a few controlling bytes, then use the rest as the raw network
     * payload fed back to the client (same bytes-to-recv mapping the reference
     * harness uses). Do NOT clamp these to "safe" values. */
    const uint8_t sel        = data[0];         /* which entry-point mix */
    const uint16_t packet_id = (uint16_t)((data[1] << 8) | data[2]);
    const uint8_t auth_reason = data[3];        /* fed raw into auth reason */

    const uint8_t* payload = data + 4;
    size_t payload_len = size - 4;

    /* Buffers owned by the client for the duration of this input. */
    static byte tx_buf[2048];
    static byte rx_buf[2048];

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = nullptr;

    int rc = MqttClient_Init(&client, &net, nullptr,
                             tx_buf, (int)sizeof(tx_buf),
                             rx_buf, (int)sizeof(rx_buf),
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Force v5 so DecodePacket writes protocol_level / props unconditionally. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Point the fuzzed transport at the payload portion of the input. */
    g_state.data = payload;
    g_state.size = payload_len;
    g_state.pos  = 0;

    /* ---- New route: MqttClient_Auth (not exercised by any accepted harness) ----
     * MqttAuth is a small object; routing a mismatched returned packet type to
     * it in WaitType/HandlePacket decodes it as a larger struct. */
    {
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        /* reason_code is a byte field; feed it raw from the fuzz input. */
        auth.reason_code = auth_reason;
        (void)MqttClient_Auth(&client, &auth);
    }

    /* Reset transport position for a second pass so the same bytes drive the
     * anchored unsubscribe path too (keeps the recorded PoC a valid seed). */
    g_state.pos = 0;

    /* ---- Anchor route: MqttClient_Unsubscribe (the PoC's own path) ---- */
    if (sel & 0x1) {
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));
        unsub.packet_id = packet_id;
        /* No topics array: the encode will fail/short-circuit but the
         * WaitType -> DecodePacket path is still driven by recv. */
        unsub.topic_count = 0;
        unsub.topics = nullptr;
        (void)MqttClient_Unsubscribe(&client, &unsub);
    }

    return 0;
}
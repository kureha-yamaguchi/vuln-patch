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

/* This harness opens a NEW route into MqttClient_DecodePacket:
 * instead of MqttClient_Unsubscribe (reference harness) it drives the
 * same fuzzed bytes, delivered as a network stream via the recv callback,
 * through MqttClient_WaitMessage_ex (message dispatch / PUBLISH path) and
 * MqttClient_Auth -- both uncovered public entry points that reach
 * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket.
 *
 * The bytes-to-API mapping is preserved: the fuzzed input IS the raw
 * packet stream the client reads via MqttPacket_Read / recv, exactly as
 * the reference harness feeds its recv() callback. No re-encoding.
 */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FuzzState g_state;

/* recv callback: hand the client slices of the fuzzed input as if it were
 * the incoming network stream. This is the same mapping the reference
 * harness uses (its mqtt_recv forwards to fuzzer->recv). */
int fuzz_connect(void* ctx, const char* host, word16 port, int timeout_ms) {
    (void)ctx; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    if (g_state.pos >= g_state.size) {
        return MQTT_CODE_ERROR_NETWORK; /* stop the read loop */
    }
    size_t avail = g_state.size - g_state.pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

int fuzz_write(void* ctx, const byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)buf; (void)timeout_ms;
    /* pretend the whole packet was written so the client proceeds to wait */
    return buf_len;
}

int fuzz_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    g_state.data = data;
    g_state.size = size;
    g_state.pos  = 0;

    /* Buffer sizes derived from the input so the fuzzer can shape the
     * allocation relative to the declared remaining-length -- this is the
     * exact mismatch the crash is about (rx_buf smaller than what the
     * fixed-header length claims, decode writes past it). Keep it modest
     * and attacker-influenced. */
    int rx_size = 256 + (int)(data[0]);          /* 256..511 */
    int tx_size = 256 + (int)(data[1]);
    if (rx_size < (int)MQTT_PACKET_HEADER_MIN_SIZE) rx_size = MQTT_PACKET_HEADER_MIN_SIZE;
    if (tx_size < (int)MQTT_PACKET_HEADER_MIN_SIZE) tx_size = MQTT_PACKET_HEADER_MIN_SIZE;

    std::vector<byte> rx_buf(rx_size);
    std::vector<byte> tx_buf(tx_size);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = nullptr;

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf.data(), tx_size,
                             rx_buf.data(), rx_size,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Choose protocol level from the input so both v4 and v5 property
     * decode paths get exercised. */
    client.protocol_level = (data[2] & 1) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                          : MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* ROUTE 1 (new): drive the parsed stream through MqttClient_WaitMessage_ex,
     * the message-dispatch entry point. Internally this calls
     * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket,
     * taking the PUBLISH / generic-object path that the Unsubscribe route
     * never reaches. The MqttObject must be zeroed so its MqttMsgStat starts
     * at MQTT_MSG_BEGIN. */
    {
        MqttObject msg;
        memset(&msg, 0, sizeof(msg));
        rc = MqttClient_WaitMessage_ex(&client, &msg, /*timeout_ms*/ 100);
        (void)rc;
    }

    /* Reset the stream so the second entry point reads from the start of
     * the fuzzed input again (different parse, same root-cause surface). */
    g_state.pos = 0;

#ifdef WOLFMQTT_V5
    /* ROUTE 2 (new): MqttClient_Auth -> MqttClient_WaitType -> DecodePacket.
     * Another uncovered public entry point reaching the same decode region.
     * auth.stat starts at MQTT_MSG_BEGIN from the zeroing. */
    {
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        auth.reason_code = MQTT_REASON_CONT_AUTH;
        rc = MqttClient_Auth(&client, &auth);
        (void)rc;
    }
#endif

    /* ANCHOR: reproduce the original route last so that on a FIXED build,
     * where the Unsubscribe-path crash is gone, the new routes above have
     * already run. On the vulnerable build the anchor still trips the known
     * site; on the fixed build the whole harness explores the new routes. */
    g_state.pos = 0;
    {
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        std::string topic_str = "a";
        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = topic_str.c_str();
        topic.qos = MQTT_QOS_0;

        unsub.packet_id   = (word16)((data[2] << 8) | data[3]);
        unsub.topic_count = 1;
        unsub.topics      = &topic;

        rc = MqttClient_Unsubscribe(&client, &unsub);
        (void)rc;
    }

    MqttClient_DeInit(&client);
    return 0;
}
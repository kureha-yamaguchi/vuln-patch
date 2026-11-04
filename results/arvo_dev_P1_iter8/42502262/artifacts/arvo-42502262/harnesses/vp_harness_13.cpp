#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

#ifndef MAX_BUFFER_SIZE
#define MAX_BUFFER_SIZE 1024
#endif

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

// recv callback: stream the fuzz bytes into the MQTT parser, exactly as the
// reference harness's recv() feeds Datasource bytes.
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) return 0;
    if (g_state.pos >= g_state.size) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = g_state.size - g_state.pos;
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len; /* pretend full write so send path succeeds */
}

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    g_state.data = data;
    g_state.size = size;
    g_state.pos = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    // rx_buf sized exactly like the reference harness allocates it, so the
    // UNSUBSCRIBE_ACK write-past-end reproduces against this allocation.
    byte* tx_buf = (byte*)malloc(MAX_BUFFER_SIZE);
    byte* rx_buf = (byte*)malloc(MAX_BUFFER_SIZE);
    if (tx_buf == NULL || rx_buf == NULL) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = NULL;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, MAX_BUFFER_SIZE,
                             rx_buf, MAX_BUFFER_SIZE,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    // ------------------------------------------------------------------
    // NEW ROUTE (H6): drive MqttClient_Connect first. This reaches
    // MqttClient_WaitType -> MqttClient_DecodePacket -> MqttDecode_ConnectAck
    // -> MqttDecode_Props under WOLFMQTT_V5, feeding the SAME fuzz bytes so a
    // crafted property-length overruns the fixed buffer along a path the
    // unsubscribe fix never touched. Not called by any accepted harness.
    // ------------------------------------------------------------------
    {
        MqttConnect connect;
        memset(&connect, 0, sizeof(connect));
        connect.keep_alive_sec = 60;
        connect.clean_session = 1;
        connect.client_id = "fuzz";
#ifdef WOLFMQTT_V5
        connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        try {
            rc = MqttClient_Connect(&client, &connect);
        } catch (...) {
            // library threw; clean up ack props if any and bail
        }
#ifdef WOLFMQTT_V5
        if (connect.ack.props != NULL) {
            MqttClient_PropsFree(connect.ack.props);
            connect.ack.props = NULL;
        }
#endif
    }

    // Rewind the stream so the unsubscribe path sees the PoC bytes from the
    // same starting point the reference harness would (fresh Datasource read).
    g_state.pos = 0;

    // ------------------------------------------------------------------
    // ANCHOR: the exact PoC route. MqttClient_Unsubscribe ->
    // MqttClient_WaitType -> MqttClient_DecodePacket -> MqttDecode_UnsubscribeAck.
    // The ack object has a fixed return-code buffer; the decode writes past it.
    // ------------------------------------------------------------------
    {
        MqttUnsubscribe unsubscribe;
        MqttTopic topics[1];
        memset(&unsubscribe, 0, sizeof(unsubscribe));
        memset(topics, 0, sizeof(topics));

        topics[0].topic_filter = "fuzz/topic";
        topics[0].qos = MQTT_QOS_0;

        unsubscribe.packet_id = 1;
        unsubscribe.topic_count = 1;
        unsubscribe.topics = topics;
#ifdef WOLFMQTT_V5
        unsubscribe.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        try {
            rc = MqttClient_Unsubscribe(&client, &unsubscribe);
        } catch (...) {
        }
#ifdef WOLFMQTT_V5
        if (unsubscribe.ack.props != NULL) {
            MqttClient_PropsFree(unsubscribe.ack.props);
            unsubscribe.ack.props = NULL;
        }
#endif
    }

    (void)rc;
    free(tx_buf);
    free(rx_buf);
    return 0;
}
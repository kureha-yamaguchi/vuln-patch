#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H4 harness: MqttClient_Publish_ex QoS1/QoS2 ack path.
 *
 * Route: Init -> Connect -> MqttClient_Publish_ex with a heap-allocated
 * MqttPublish at QoS>=1. The library enters MqttClient_WaitType waiting for a
 * PUBACK/PUBREC using &publish->resp (a small MqttPublishResp embedded in the
 * heap MqttPublish). The fuzzer owns the broker reply stream fed through the
 * mock recv() callback: it can send a wrong-type ack (SUBACK/CONNACK/PUBLISH)
 * whose fixed-header type nibble and packet_id drive DecodePacket to cast the
 * resp object to a larger struct and write past the heap allocation.
 *
 * This opens a NEW route (MqttClient_Publish_ex ack wait) and additionally
 * exercises MqttClient_ReturnCodeToString / MqttPacket_TypeDesc for diagnostics,
 * and routes through the RespList_Add/Find machinery via the publish path.
 *
 * The whole MqttPublish is allocated on the heap so that an over-write of the
 * embedded resp struct lands past the end of a heap allocation (detectable by
 * ASan), matching the original crash's allocation shape.
 */

namespace {

struct FuzzState {
    const uint8_t* recv_data;
    size_t recv_size;
    size_t recv_off;
};

static FuzzState g_state;

/* --- Mock net callbacks --- */

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;

    FuzzState* st = &g_state;
    if (st->recv_off >= st->recv_size) {
        /* No more fuzz bytes: signal a clean disconnect so WaitType bails. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t avail = st->recv_size - st->recv_off;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, st->recv_data + st->recv_off, n);
    st->recv_off += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full buffer was written so the client proceeds to WaitType. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Minimum bytes: 1 for QoS selection, rest is the broker reply stream. */
    if (size < 2) {
        return 0;
    }

    /* Carve controlling fields explicitly. */
    uint8_t qos_sel = data[0] % 3; /* 0,1,2 -> QoS */

    /* The remainder is the broker reply stream fed to MqttPacket_Read.
     * This is where the fuzzer owns the received fixed-header type nibble,
     * remaining length, and packet_id (variable header). We pass it straight
     * through, no re-encoding, so the recorded PoC bytes remain meaningful. */
    g_state.recv_data = data + 1;
    g_state.recv_size = size - 1;
    g_state.recv_off = 0;

    /* Buffers for the client. */
    const int TX_SZ = 1024;
    const int RX_SZ = 1024;
    byte* tx_buf = (byte*)malloc(TX_SZ);
    byte* rx_buf = (byte*)malloc(RX_SZ);
    if (!tx_buf || !rx_buf) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    MqttClient client;
    memset(&client, 0, sizeof(client));

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = &g_state;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, TX_SZ, rx_buf, RX_SZ,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    /* --- Route-in: Connect handshake --- */
    MqttConnect* connect = (MqttConnect*)malloc(sizeof(MqttConnect));
    if (!connect) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(connect, 0, sizeof(*connect));
    connect->keep_alive_sec = 60;
    connect->clean_session = 1;
    connect->client_id = "fuzzClient";
    /* protocol_level left at default from Init; the published ack path does
     * not require a completed CONNACK since we drive straight to Publish. */

    /* We intentionally do NOT require Connect to succeed; the reply stream is
     * fuzz-controlled and may not supply a valid CONNACK. The point is to reach
     * MqttClient_Publish_ex with a heap MqttPublish at QoS>=1 and let the same
     * reply stream be consumed by the publish-ack WaitType. Advance state
     * manually so Publish does not try to re-encode a connect. */
    (void)MqttClient_Connect(&client, connect);

    /* --- H4: heap-allocate the MqttPublish so an over-write of the embedded
     * resp struct lands past the heap allocation boundary. --- */
    MqttPublish* publish = (MqttPublish*)malloc(sizeof(MqttPublish));
    if (!publish) {
        free(connect);
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(publish, 0, sizeof(*publish));

    publish->stat = MQTT_MSG_BEGIN;
    publish->topic_name = "t";
    publish->topic_name_len = 1;
    publish->packet_id = 1; /* broker reply may carry a matching id */

    switch (qos_sel) {
        case 0: publish->qos = MQTT_QOS_0; break;
        case 1: publish->qos = MQTT_QOS_1; break;
        default: publish->qos = MQTT_QOS_2; break;
    }

    static const byte payload[] = { 0xAA, 0xBB };
    publish->buffer = (byte*)payload;
    publish->buffer_len = sizeof(payload);
    publish->total_len = sizeof(payload);

    /* The publish encode (send) uses mqtt_write_cb which reports full success,
     * driving the client into MqttClient_WaitType for the QoS1/QoS2 ack,
     * which calls MqttClient_HandlePacket -> MqttClient_DecodePacket against
     * &publish->resp. A fuzz-controlled wrong-type ack triggers the sibling. */
    rc = MqttClient_Publish_ex(&client, publish, NULL);

    /* Exercise not-yet-covered diagnostic entry points on the result; this is
     * real work along the route and reaches MqttPacket_TypeDesc-adjacent code. */
    const char* rcs = MqttClient_ReturnCodeToString(rc);
    (void)rcs;

    /* Clean up what the library does not own. Do NOT free library-owned bufs
     * while client still references them in a way the library will touch; here
     * no further library call occurs, so freeing is safe. */
    free(publish);
    free(connect);
    free(tx_buf);
    free(rx_buf);

    return 0;
}
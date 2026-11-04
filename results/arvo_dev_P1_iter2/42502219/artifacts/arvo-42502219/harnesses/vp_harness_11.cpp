#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* Harness state: the fuzzed packet bytes are fed to the client through the
 * recv callback exactly as the reference harness does (no re-encoding, no
 * length prefix) so the recorded PoC remains a valid seed. */
namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = (g_state.pos < g_state.size) ?
        (g_state.size - g_state.pos) : 0;
    if (remain == 0) {
        /* Signal EOF so the read loop terminates instead of blocking. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend all bytes were written so encode paths proceed. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) {
        return 0;
    }

    /* Carve: first byte selects which uncovered public entry point drives the
     * same wait/decode chain into the touched region. The remaining bytes are
     * fed VERBATIM to the client's rx buffer through the recv callback -- this
     * preserves the reference harness's byte-to-API mapping, so the recorded
     * PoC still reaches MqttDecode_Vbi via MqttDecode_Disconnect. */
    uint8_t mode = data[0] % 4;

    g_state.data = data + 1;
    g_state.size = size - 1;
    g_state.pos = 0;

    /* Allocate rx/tx buffers -- the region reads from client->rx_buf, which is
     * the memory the original overflow walked off the end of. */
    const int BUF_SZ = 1024;
    byte* tx_buf = (byte*)malloc(BUF_SZ);
    byte* rx_buf = (byte*)malloc(BUF_SZ);
    if (tx_buf == NULL || rx_buf == NULL) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = &client;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, BUF_SZ, rx_buf, BUF_SZ,
                             1000 /*timeout_ms*/);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the same parsed state through DIFFERENT public entry points. Each
     * of these funnels into MqttClient_WaitType -> MqttClient_DecodePacket,
     * the shared region that holds MqttDecode_Vbi / MqttDecode_Props. The recv
     * callback supplies the fuzzed bytes as the "received" packet, so the
     * decode chain walks the fuzzed buffer exactly as in the original crash. */
    switch (mode) {
        case 0: {
            /* NEW ROUTE: Unsubscribe -> WaitType wait-loop. */
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));
            MqttTopic topic;
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = "a";
            topic.qos = MQTT_QOS_0;
            unsub.packet_id = 1;
            unsub.topic_count = 1;
            unsub.topics = &topic;
            (void)MqttClient_Unsubscribe(&client, &unsub);
            break;
        }
        case 1: {
            /* NEW ROUTE: Ping_ex -> WaitType wait-loop. */
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            (void)MqttClient_Ping_ex(&client, &ping);
            break;
        }
        case 2: {
#ifdef WOLFMQTT_V5
            /* NEW ROUTE: Auth -> WaitType wait-loop (V5 only). */
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            (void)MqttClient_Auth(&client, &auth);
#else
            (void)MqttClient_WaitMessage(&client, 1000);
#endif
            break;
        }
        default: {
            /* ANCHOR: the exact path the recorded PoC exercises --
             * WaitMessage -> WaitType -> DecodePacket -> Decode_Disconnect
             * -> Decode_Props -> Decode_Vbi. */
            (void)MqttClient_WaitMessage(&client, 1000);
            break;
        }
    }

    /* Clean up any props the decode chain may have allocated on client->msg. */
#ifdef WOLFMQTT_V5
    if (client.msg.disconnect.props != NULL) {
        MqttProps_Free(client.msg.disconnect.props);
        client.msg.disconnect.props = NULL;
    }
#endif

    free(tx_buf);
    free(rx_buf);
    return 0;
}
#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/*
 * H3: MqttClient_WaitMessage_ex
 *
 * Route: Init client with a mock transport whose recv() returns fuzzer-fed
 * bytes, then call MqttClient_WaitMessage_ex(client, msg, timeout). This drives
 * MqttPacket_Read -> MqttClient_DecodePacket with an arbitrary incoming packet
 * whose fixed-header type nibble, remaining-length varint and packet_id are
 * fully fuzzer controlled. WaitMessage uses wait_type ANY and packet_obj set to
 * the user MqttObject, so DecodePacket switches on whatever type arrives and
 * casts the object to that packet-type struct without any type-equality guard.
 *
 * Byte-to-API mapping matches the reference harness: the raw fuzz bytes become
 * the stream the recv() callback hands to MqttPacket_Read, one chunk per call,
 * exactly like the reference harness's recv(). No re-encoding, no length prefix.
 */

namespace {

struct FuzzStream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzStream g_stream;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) {
        return 0;
    }
    FuzzStream* s = &g_stream;
    if (s->pos >= s->size) {
        /* nothing left: signal read error so library unwinds cleanly */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = s->size - s->pos;
    size_t n = (size_t)buf_len;
    if (n > avail) {
        n = avail;
    }
    memcpy(buf, s->data + s->pos, n);
    s->pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend all bytes written; we never model the broker's side channel. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1) {
        return 0;
    }

    /* Buffers for the client. Large enough to hold the PoC packet. */
    static const int kBufSize = 16 * 1024;
    byte* tx_buf = (byte*)malloc(kBufSize);
    byte* rx_buf = (byte*)malloc(kBufSize);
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
    net.context = NULL;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, kBufSize,
                             rx_buf, kBufSize,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Exercise the v5 props-decode branch which gates protocol_level writes. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
#endif

    /* Point the mock transport stream at the raw fuzz bytes.
     * This is the same byte-to-API mapping as the reference harness: the
     * fuzzer owns every byte of the pushed packet including the type nibble
     * and remaining-length varint. */
    g_stream.data = data;
    g_stream.size = size;
    g_stream.pos  = 0;

    /* The generic receive / server-push path. WaitMessage_ex passes the user
     * MqttObject as packet_obj with wait_type ANY, so DecodePacket switches on
     * whatever type the wire supplies and casts this object to that struct.
     *
     * We call it in a bounded loop so that re-entrant states (MQTT_MSG_WAIT ->
     * MQTT_MSG_READ -> MQTT_MSG_READ_PAYLOAD) get driven by successive chunks
     * of the same fuzz stream, exercising the stat-field re-entry path. */
    MqttObject msg;
    memset(&msg, 0, sizeof(msg));

    for (int iter = 0; iter < 8; iter++) {
        memset(&msg, 0, sizeof(msg));
        rc = MqttClient_WaitMessage_ex(&client, &msg, 1000);
        if (rc == MQTT_CODE_SUCCESS) {
            /* got a full message; try to pull another from the stream */
            if (g_stream.pos >= g_stream.size) {
                break;
            }
            continue;
        }
#ifdef WOLFMQTT_NONBLOCK
        if (rc == MQTT_CODE_CONTINUE) {
            if (g_stream.pos >= g_stream.size) {
                break;
            }
            continue;
        }
#endif
        /* error or EOF */
        break;
    }

    /* Release any properties the decode path may have allocated into msg so we
     * don't leak on the fixed build (library owns nothing of ours here). */
#ifdef WOLFMQTT_V5
    if (msg.publish.props != NULL) {
        MqttClient_PropsFree(msg.publish.props);
        msg.publish.props = NULL;
    }
#endif

    free(tx_buf);
    free(rx_buf);
    return 0;
}
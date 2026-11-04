#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// Fuzz-driven network layer: recv() hands the fuzz bytes back to the client
// so the parser decodes them from client->rx_buf, exactly as the reference
// harness does (no re-encoding of the PoC bytes).

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;
    size_t avail = (g_state.pos < g_state.size)
                       ? (g_state.size - g_state.pos)
                       : 0;
    if (avail == 0) {
        /* No more bytes: signal network error so the client stops reading. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded so encode paths complete. */
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a byte to shape the packet type and some payload. */
    if (size < 4)
        return 0;

    /* ----- Carve the controlling fields explicitly, give libFuzzer the
     * full range (do NOT clamp to "safe" values). The whole remaining
     * buffer becomes the rx stream the parser reads.                    */

    /* Build a mutable copy we can lightly shape toward the PUBLISH path
     * while still forwarding the fuzz bytes verbatim as the stream.      */
    size_t buflen = size;
    uint8_t* buf = (uint8_t*)malloc(buflen);
    if (buf == nullptr)
        return 0;
    memcpy(buf, data, buflen);

    /* H4 route: force the first (fixed-header) byte to a PUBLISH packet
     * type so MqttClient_DecodePacket dispatches to MqttDecode_Publish,
     * which then calls MqttDecode_Props over the remaining buffer.
     * Keep the low nibble (flags/QoS) under fuzzer control.             */
    buf[0] = (uint8_t)(0x30 | (data[0] & 0x0F));

    g_state.data = buf;
    g_state.size = buflen;
    g_state.pos = 0;

    /* ----- Allocate rx/tx buffers. Keep rx buffer modestly sized so the
     * remain_len / props_len arithmetic in MqttDecode_Props readily
     * exceeds the bytes actually present (the sibling condition).        */
    const int RX_SIZE = 256;
    const int TX_SIZE = 256;
    byte* rx_buf = (byte*)malloc(RX_SIZE);
    byte* tx_buf = (byte*)malloc(TX_SIZE);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(buf); free(rx_buf); free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, RX_SIZE);
    memset(tx_buf, 0, TX_SIZE);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &client;

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf, TX_SIZE,
                             rx_buf, RX_SIZE,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(buf); free(rx_buf); free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ----- NEW ROUTE: drive the PUBLISH path through MqttClient_Publish_ex.
     * This is not called by any accepted harness. It encodes an outgoing
     * publish (exercising the encode/write side) and, for QoS>0, waits on
     * the broker response via MqttClient_WaitType -> MqttClient_DecodePacket.
     * Our recv() feeds the fuzz bytes (shaped as a PUBLISH packet) so the
     * client parses them with MqttDecode_Publish -> MqttDecode_Props ->
     * MqttDecode_Vbi: the H4 sibling site.                               */
    MqttPublish publish;
    memset(&publish, 0, sizeof(publish));

    /* QoS derived from fuzz bytes; QoS1/2 trigger the wait-for-response
     * path that reaches the decode region. Keep it fuzzer-controlled.    */
    switch (data[1] % 3) {
        case 0: publish.qos = MQTT_QOS_0; break;
        case 1: publish.qos = MQTT_QOS_1; break;
        default: publish.qos = MQTT_QOS_2; break;
    }
    publish.retain   = (data[2] & 0x01) ? 1 : 0;
    publish.duplicate = 0;
    publish.topic_name = "f";
    publish.topic_name_len = 1;
    publish.packet_id = (word16)((data[2] << 8) | data[3]);
    publish.total_len = 0;
    publish.buffer = nullptr;
    publish.buffer_len = 0;
#ifdef WOLFMQTT_V5
    publish.protocol_level = client.protocol_level;
#endif

    (void)MqttClient_Publish_ex(&client, &publish, /*pubCb*/ nullptr);

    /* ----- Also drive the generic wait path with a fresh stream position,
     * so that even if the publish encode rejected the shaped topic, the
     * decode region still sees the PUBLISH-shaped fuzz bytes directly.   */
    g_state.pos = 0;
    client.msg.stat.read = MQTT_MSG_BEGIN;
    (void)MqttClient_WaitMessage(&client, 1000);

    MqttClient_DeInit(&client);

    free(buf);
    free(rx_buf);
    free(tx_buf);
    return 0;
}
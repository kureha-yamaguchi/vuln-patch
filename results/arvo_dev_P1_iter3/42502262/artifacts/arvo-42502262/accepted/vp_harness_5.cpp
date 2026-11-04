#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// ---------------------------------------------------------------------------
// This harness drives H4: reach MqttDecode_PublishResp (inside
// MqttClient_DecodePacket) via MqttClient_Publish_ex with QoS>=1. The publish
// encode succeeds, the client then WAITs for a PUBLISH_ACK/REC/REL/COMP; our
// recv callback feeds the fuzz bytes (the same (data,size) mapping the
// reference harness uses - raw bytes into the read seam, no re-encoding) so
// that the on-the-wire type byte selects the PublishResp decoder and the per-
// packet length/property fields are attacker controlled against the fixed
// MqttPublishResp caller object.
// ---------------------------------------------------------------------------

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

// recv callback: streams the fuzz bytes to MqttPacket_Read. When exhausted,
// return error so the wait loop terminates rather than spinning.
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) {
        return 0;
    }
    if (g_state.pos >= g_state.size) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = g_state.size - g_state.pos;
    size_t n = (size_t)buf_len;
    if (n > remain) {
        n = remain;
    }
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    // Pretend the whole packet was written so the client proceeds to the wait.
    return buf_len;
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
    // Need at least a couple of control bytes plus some payload for the read.
    if (size < 4) {
        return 0;
    }

    // Carve a few controlling bytes. We deliberately give libFuzzer full range
    // over the QoS selection and packet-id so it can vary the ack type the
    // client waits for (PUBLISH_ACK for QoS1, PUBLISH_REC for QoS2). The
    // remainder is fed verbatim into the recv seam -- this preserves the PoC's
    // bytes-to-API mapping (raw bytes to MqttPacket_Read, no re-encoding).
    const uint8_t ctrl = data[0];
    const uint8_t qos_sel = data[1] % 2;      // 0 -> QoS1, 1 -> QoS2
    const uint16_t pkt_id = (uint16_t)((data[2] << 8) | data[3]);

    const uint8_t* payload = data + 4;
    size_t payload_size = size - 4;

    g_state.data = payload;
    g_state.size = payload_size;
    g_state.pos = 0;

    // Allocate client buffers on the heap so an over-decode past the caller
    // packet object (MqttPublishResp) has an adjacent-heap context similar to
    // the recorded PoC (its small 'ack' object was heap allocated).
    const int tx_len = 1024;
    const int rx_len = 1024;
    byte* tx_buf = (byte*)malloc(tx_len);
    byte* rx_buf = (byte*)malloc(rx_len);
    if (tx_buf == NULL || rx_buf == NULL) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, tx_len);
    memset(rx_buf, 0, rx_len);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = NULL;

    int rc = MqttClient_Init(&client, &net, NULL,
        tx_buf, tx_len, rx_buf, rx_len, 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    // Build a publish with QoS>=1 so that, after the (mocked) send, the client
    // enters MqttClient_WaitType for the PUBLISH ack and MqttClient_DecodePacket
    // runs MqttDecode_PublishResp into a fixed MqttPublishResp object with
    // attacker-controlled packet bytes -- the H4 sibling of the original
    // UnsubscribeAck overflow.
    MqttPublish publish;
    memset(&publish, 0, sizeof(publish));

    std::string topic_str = "a";
    publish.topic_name = topic_str.c_str();
    publish.topic_name_len = (word16)topic_str.size();
    publish.packet_id = pkt_id;
    publish.qos = (qos_sel == 0) ? MQTT_QOS_1 : MQTT_QOS_2;
    publish.retain = (ctrl & 0x1) ? 1 : 0;
    publish.duplicate = (ctrl & 0x2) ? 1 : 0;

    // Small payload so the encode fits in tx_buf.
    static byte small_payload[2] = { 0x00, 0x00 };
    publish.buffer = small_payload;
    publish.buffer_len = sizeof(small_payload);
    publish.total_len = sizeof(small_payload);
#ifdef WOLFMQTT_V5
    publish.protocol_level = client.protocol_level;
#endif

    // This is the anchored call: it encodes+writes (mocked) then waits for the
    // ack, decoding our fuzz bytes through MqttClient_DecodePacket ->
    // MqttDecode_PublishResp. The on-wire type byte in the payload decides
    // which branch runs; we hand libFuzzer the full range of those bytes.
    rc = MqttClient_Publish_ex(&client, &publish, NULL);
    (void)rc;

#ifdef WOLFMQTT_V5
    if (publish.props != NULL) {
        MqttClient_PropsFree(publish.props);
        publish.props = NULL;
    }
    if (publish.resp.props != NULL) {
        MqttClient_PropsFree(publish.resp.props);
        publish.resp.props = NULL;
    }
#endif

    MqttClient_DeInit(&client);

    free(tx_buf);
    free(rx_buf);
    return 0;
}
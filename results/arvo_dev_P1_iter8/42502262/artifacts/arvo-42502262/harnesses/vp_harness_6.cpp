#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- recv/write backing: serve the fuzz bytes as the incoming stream ---- */
namespace {

struct FuzzStream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzStream g_stream;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

/* Serve bytes from the fuzz input, exactly mirroring how the reference
 * harness's recv() feeds (data,size) into MqttPacket_Read. No re-encoding:
 * the library pulls header + remaining-length + payload straight from here. */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = g_stream.size - g_stream.pos;
    if (avail == 0) {
        /* nothing left: signal error so WaitType unwinds instead of spinning */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_stream.data + g_stream.pos, n);
    g_stream.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend we wrote everything so the publish encode/send succeeds */
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a couple of bytes to carve the QoS selector plus
     * something to feed the stream. */
    if (size < 2) return 0;

    /* Carve one selector byte for QoS (1 or 2) so the Publish takes the
     * ack-waiting flow (-> WaitType -> DecodePacket -> MqttDecode_PublishResp).
     * The REMAINDER is the recv stream, fed verbatim to the API the same way
     * the reference harness feeds the PoC. */
    uint8_t sel = data[0];
    const uint8_t* stream_data = data + 1;
    size_t stream_size = size - 1;

    MqttQoS qos = (sel & 1) ? MQTT_QOS_1 : MQTT_QOS_2;

    g_stream.data = stream_data;
    g_stream.size = stream_size;
    g_stream.pos = 0;

    /* Buffers large enough for the client. Keep them heap-allocated and
     * fixed-size so an overflow in the decode region writes past *these*. */
    const int RX_SIZE = 1024;
    const int TX_SIZE = 1024;
    byte* rx_buf = (byte*)malloc(RX_SIZE);
    byte* tx_buf = (byte*)malloc(TX_SIZE);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, RX_SIZE);
    memset(tx_buf, 0, TX_SIZE);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = nullptr;

    int rc;

    try {
        rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf, TX_SIZE,
                             rx_buf, RX_SIZE,
                             /*cmd_timeout_ms*/ 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            free(rx_buf);
            free(tx_buf);
            return 0;
        }

#ifdef WOLFMQTT_V5
        /* Exercise the V5 property-decode path inside MqttDecode_PublishResp
         * as well, matching the root-cause hypothesis about trusted V5 lengths. */
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        /* Build the MqttPublish for a QoS1/2 send. The topic/payload here only
         * drive the OUTBOUND encode; the vulnerable decode operates on the
         * INBOUND fuzz stream when WaitType reads the PUBLISH_ACK/REC. */
        MqttPublish publish;
        memset(&publish, 0, sizeof(publish));

        static const char topic_name[] = "f";
        static const char payload_bytes[] = "x";

        publish.stat = MQTT_MSG_BEGIN;
        publish.retain = 0;
        publish.qos = qos;
        publish.duplicate = 0;
        publish.topic_name = topic_name;
        publish.topic_name_len = (word16)strlen(topic_name);
        publish.packet_id = 1;
        publish.buffer = (byte*)payload_bytes;
        publish.buffer_len = (word32)strlen(payload_bytes);
        publish.total_len = publish.buffer_len;
#ifdef WOLFMQTT_V5
        publish.protocol_level = client.protocol_level;
#endif

        /* Route in: MqttClient_Publish_ex with QoS1/2 encodes & "sends" the
         * publish (fuzz_write swallows it), then MqttClient_WaitType waits for
         * a PUBLISH_ACK/REC. MqttPacket_Read pulls from the fuzz stream into
         * client.rx_buf, and MqttClient_DecodePacket dispatches the
         * PUBLISH_ACK/REC/REL/COMP branch to MqttDecode_PublishResp with a
         * length owned entirely by the fuzz input. */
        rc = MqttClient_Publish_ex(&client, &publish, /*pubCb*/ nullptr);
        (void)rc;

        /* Clean up any V5 props the decode may have allocated onto objects
         * we still own. Do not touch anything the library frees itself. */
#ifdef WOLFMQTT_V5
        if (publish.props != nullptr) {
            MqttClient_PropsFree(publish.props);
            publish.props = nullptr;
        }
        if (publish.resp.props != nullptr) {
            MqttClient_PropsFree(publish.resp.props);
            publish.resp.props = nullptr;
        }
#endif
    } catch (...) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    free(rx_buf);
    free(tx_buf);
    return 0;
}
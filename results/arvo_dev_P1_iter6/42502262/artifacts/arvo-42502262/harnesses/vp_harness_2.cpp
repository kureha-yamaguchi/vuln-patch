#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// H3: Drive MqttClient_WaitMessage_ex (generic receive / server-push path).
// Route: Init -> Connect (mock transport feeds a CONNACK) -> WaitMessage_ex.
// The fuzzer owns every byte of the packet pushed by the mock recv callback,
// including the fixed-header type nibble and remaining-length varint. The
// WaitMessage path calls WaitType with packet_obj = &msg (an MqttObject union)
// and wait_type 0/ANY, so DecodePacket switches on whatever type arrives and
// casts into the object with no type-equality guard before the protocol_level
// write.

namespace {

// Mock network state: the harness owns a cursor into the fuzz bytes and feeds
// them to the library's recv callback.
struct FuzzNet {
    const uint8_t* data;
    size_t size;
    size_t pos;
    // A canned CONNACK to satisfy MqttClient_Connect before we hand the rest
    // of the stream to the fuzzer.
    const uint8_t* connack;
    size_t connack_len;
    size_t connack_pos;
    bool connack_done;
};

int mqtt_net_connect(void* context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_net_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzNet* n = static_cast<FuzzNet*>(context);
    if (buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }

    // First satisfy the CONNACK handshake from the canned buffer.
    if (!n->connack_done) {
        int out = 0;
        while (out < buf_len && n->connack_pos < n->connack_len) {
            buf[out++] = n->connack[n->connack_pos++];
        }
        if (n->connack_pos >= n->connack_len) {
            n->connack_done = true;
        }
        if (out == 0) {
            return MQTT_CODE_ERROR_NETWORK;
        }
        return out;
    }

    // Then feed the fuzzer-controlled stream for the server-push packet.
    int out = 0;
    while (out < buf_len && n->pos < n->size) {
        buf[out++] = n->data[n->pos++];
    }
    if (out == 0) {
        // Starve: tell the library the connection ended.
        return MQTT_CODE_ERROR_NETWORK;
    }
    return out;
}

int mqtt_net_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    // Pretend every write fully succeeds; we discard the bytes.
    return buf_len;
}

int mqtt_net_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

// Minimal valid v3.1.1 CONNACK: type=0x20, remaining len=2, flags=0, rc=0.
const uint8_t kConnAck[] = { 0x20, 0x02, 0x00, 0x00 };

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // Need a few bytes to form any packet.
    if (size < 2) {
        return 0;
    }

    // Buffers sized to fit the whole fuzz input as one received packet.
    const size_t bufSize = (size < 256 ? 256 : size) + 32;

    static bool wolfInitDone = false;
    if (!wolfInitDone) {
        // MqttClient_Init does not require a global library init in this
        // build; nothing else to do once per process.
        wolfInitDone = true;
    }

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    FuzzNet fnet;
    fnet.data = data;
    fnet.size = size;
    fnet.pos = 0;
    fnet.connack = kConnAck;
    fnet.connack_len = sizeof(kConnAck);
    fnet.connack_pos = 0;
    fnet.connack_done = false;

    net.connect = mqtt_net_connect;
    net.read = mqtt_net_recv;
    net.write = mqtt_net_write;
    net.disconnect = mqtt_net_disconnect;
    net.context = &fnet;

    byte* tx_buf = static_cast<byte*>(malloc(bufSize));
    byte* rx_buf = static_cast<byte*>(malloc(bufSize));
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
        tx_buf, (int)bufSize, rx_buf, (int)bufSize, /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    // Connect: this consumes the canned CONNACK from the mock transport.
    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "f";
#ifdef WOLFMQTT_V5
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
#endif

    rc = MqttClient_Connect(&client, &connect);
    // Whether or not Connect fully succeeds, the handshake pointer state is
    // valid; proceed to drive the generic receive path with the fuzzer's bytes.
    (void)rc;

    // H3 anchor+explore: the generic server-push receive path. The fuzzer owns
    // the entire pushed packet (type nibble, remaining-length varint, body),
    // so DecodePacket switches on an arbitrary wire type and casts into the
    // MqttObject with no type-equality check before writing.
    MqttObject msg;
    memset(&msg, 0, sizeof(msg));

    rc = MqttClient_WaitMessage_ex(&client, &msg, /*timeout_ms*/ 1000);
    (void)rc;

    // Drive a second receive to exercise the re-entry / stat-field path through
    // the same object (READ / READ_PAYLOAD state on a partially consumed msg).
    rc = MqttClient_WaitMessage_ex(&client, &msg, /*timeout_ms*/ 1000);
    (void)rc;

#ifdef WOLFMQTT_V5
    // Release any properties the decode path may have attached to the object so
    // we don't leak between iterations (library owns the tx/rx buffers, not us
    // freeing here on them).
    if (msg.publish.props != NULL) {
        MqttClient_PropsFree(msg.publish.props);
    }
#endif

    free(tx_buf);
    free(rx_buf);
    return 0;
}
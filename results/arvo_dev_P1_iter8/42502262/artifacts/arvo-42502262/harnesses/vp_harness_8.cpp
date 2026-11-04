#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// H5: drive MqttClient_Connect -> WaitType -> DecodePacket -> MqttDecode_ConnectAck
// The recv callback feeds the fuzzer bytes as the CONNECT_ACK response stream.

namespace {

struct RecvState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static RecvState g_recv;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = g_recv.size - g_recv.pos;
    if (avail == 0) {
        // Nothing left: signal error so the state machine bails out cleanly.
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_recv.data + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    // Pretend everything was written so Connect proceeds to the wait stage.
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    // Carve a couple of control bytes for protocol level selection, but let
    // the bulk of (data, size) flow verbatim into the recv stream so the
    // CONNECT_ACK fixed header / ack flags / reason code / property-length
    // fields are entirely fuzzer-owned.
    uint8_t ctrl = data[0];
    const uint8_t* stream = data;      // feed whole buffer as recv stream
    size_t stream_len = size;

    // Static buffers owned by us (never freed while library may own them;
    // here the library does not retain them beyond the call).
    static byte tx_buf[2048];
    static byte rx_buf[4096];

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = &client;

    g_recv.data = stream;
    g_recv.size = stream_len;
    g_recv.pos = 0;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, (int)sizeof(tx_buf),
                             rx_buf, (int)sizeof(rx_buf),
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    // Select protocol level from a fuzzed control byte. Give the fuzzer the
    // full range: V5 is what routes ConnectAck through MqttDecode_Props.
    client.protocol_level = (byte)((ctrl & 1) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                              : (ctrl % 6));
#else
    (void)ctrl;
#endif

    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    std::string client_id = "fz";
    connect.client_id = client_id.c_str();
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.protocol_level = client.protocol_level;

    // MqttClient_Connect encodes the CONNECT packet (through the write cb,
    // which we swallow), then enters MqttClient_WaitType waiting for a
    // CONNECT_ACK. MqttPacket_Read pulls our fuzzed stream via mqtt_recv_cb,
    // and MqttClient_DecodePacket routes a CONNECT_ACK first byte into
    // MqttDecode_ConnectAck with rx_len == bytes actually read.
    try {
        (void)MqttClient_Connect(&client, &connect);
    } catch (...) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    // Release any properties the decode may have allocated onto the ack.
    try {
        if (connect.ack.props != NULL) {
            MqttClient_PropsFree(connect.ack.props);
            connect.ack.props = NULL;
        }
    } catch (...) {
        return 0;
    }
#endif

    return 0;
}
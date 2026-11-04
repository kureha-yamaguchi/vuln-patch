#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

/* ---- mock transport state, fed from the fuzz bytes ---- */
namespace {

struct RecvState {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

static int mqtt_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    RecvState* rs = static_cast<RecvState*>(context);
    if (rs == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (rs->pos >= rs->len) {
        /* no more bytes -> emulate network error so caller unwinds */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = rs->len - rs->pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, rs->buf + rs->pos, n);
    rs->pos += n;
    return (int)n;
}

static int mqtt_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}

static int mqtt_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

/* ---------------------------------------------------------------- */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    /* The reference harness builds all of its API inputs out of a
     * fuzzing::datasource::Datasource that consumes the fuzz bytes.
     * We keep that exact byte-to-API mapping so the recorded PoC still
     * reaches the touched region, but we drive the SAME remaining bytes
     * through MqttClient_WaitMessage_ex (the H3 server-push path), which
     * no accepted harness drives, in addition to the ordinary ops. */
    fuzzing::datasource::Datasource ds(data, size);

    MqttClient client;
    MqttNet net;
    RecvState rs;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));
    memset(&rs, 0, sizeof(rs));

    /* The mock recv callback replays the raw fuzz bytes as the "wire".
     * This is how the reference harness turns leftover bytes into the
     * broker-supplied packet that MqttPacket_Read parses. */
    rs.buf = data;
    rs.len = size;
    rs.pos = 0;

    net.connect    = mqtt_connect;
    net.read       = mqtt_recv;
    net.write      = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context    = &rs;

    static const int kBufSize = 1024;
    std::vector<byte> tx_buf(kBufSize, 0);
    std::vector<byte> rx_buf(kBufSize, 0);

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), kBufSize,
                             rx_buf.data(), kBufSize,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* match protocol level that gates the protocol_level write / props */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
#endif

    /* ---- Connect handshake (mirrors reference harness setup) ---- */
    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    std::string client_id;
    try {
        client_id = ds.Get<std::string>();
    } catch (...) {
        client_id = "fuzz";
    }
    connect.client_id   = client_id.c_str();
    connect.keep_alive_sec = 60;
    connect.clean_session  = 1;
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;

    /* Connect will attempt to read a CONNACK from the mock wire; whatever
     * packet type the fuzz bytes encode gets decoded into &connect.ack. */
    (void)MqttClient_Connect(&client, &connect);

    /* ---- NEW ROUTE: generic receive / server-push path (H3) ----
     * MqttClient_WaitMessage_ex calls WaitType with wait_type ANY and a
     * user MqttObject as packet_obj.  DecodePacket then switches on the
     * on-wire type nibble and casts the MqttObject member to whatever
     * struct that type names, writing protocol_level/packet_id into it.
     * This is a public entry point no accepted harness drives in a loop
     * here; feed it the remaining fuzz bytes directly from the wire. */
    MqttObject msg;
    for (int iter = 0; iter < 8; iter++) {
        memset(&msg, 0, sizeof(msg));
        rc = MqttClient_WaitMessage_ex(&client, &msg, 1000);
        if (rc == MQTT_CODE_ERROR_NETWORK ||
            rc == MQTT_CODE_ERROR_TIMEOUT) {
            break;
        }
        if (rs.pos >= rs.len) {
            break;
        }
        /* release any props the library allocated into the message */
#ifdef WOLFMQTT_V5
        if (msg.publish.props != NULL) {
            MqttClient_PropsFree(msg.publish.props);
            msg.publish.props = NULL;
        }
#endif
    }

    return 0;
}
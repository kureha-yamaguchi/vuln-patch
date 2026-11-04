#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <vector>
#include <string>

/* ------------------------------------------------------------------ *
 * H2 harness: drive the PUBLISH decode path (MqttClient_WaitMessage ->
 * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket
 * -> MqttDecode_Publish). The mock recv transport feeds fuzz bytes into
 * client->rx_buf; a PUBLISH packet whose declared remaining-length / topic
 * length exceeds the allocated rx buffer overflows the same heap region as
 * the PoC's UNSUBSCRIBE_ACK path.
 * ------------------------------------------------------------------ */

#define RXTX_SIZE 256   /* small rx/tx buffers so over-declared lengths overflow */

namespace {

struct FuzzTransport {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzTransport* t = static_cast<FuzzTransport*>(context);
    if (t == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (t->pos >= t->len) {
        /* no more data: signal network error so the state machine unwinds */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = t->len - t->pos;
    size_t want = (size_t)buf_len;
    size_t n = (want < avail) ? want : avail;
    memcpy(buf, t->buf + t->pos, n);
    t->pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend we wrote everything */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_msg_cb(MqttClient* client, MqttMessage* msg,
                       byte msg_new, byte msg_done)
{
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    /* Build a Datasource over the PoC/fuzz bytes, exactly as the reference
     * harness does, so the recorded seed keeps its byte-to-API meaning for
     * the parts we consume up-front. */
    fuzzing::datasource::Datasource ds(data, size);

    /* Pull a QoS-like selector and a packet-id-like value from the front the
     * same way the reference harness pulls per-call fields; let the fuzzer own
     * these (do not clamp). The remaining bytes become the raw wire bytes that
     * the mock transport feeds into rx_buf. */
    std::vector<uint8_t> wire;
    try {
        /* consume a couple of control bytes (mirrors the reference harness
         * draining small fields before the payload) */
        (void)ds.Get<uint8_t>();
        (void)ds.Get<uint8_t>();
        /* the rest of the datasource is the raw packet stream */
        wire = ds.GetData(0);
    } catch ( ... ) {
        /* if the datasource is exhausted, fall back to using the raw input */
        wire.assign(data, data + size);
    }

    if (wire.empty()) {
        wire.assign(data, data + size);
    }

    /* Force the first byte to be a PUBLISH packet (type nibble 0x3), while
     * leaving the low nibble (DUP/QoS/RETAIN flags) under fuzzer control so
     * QoS>0 response-encode paths are also exercised. This splices the fixed
     * header "dialect" byte so the fuzzer starts inside the PUBLISH branch
     * instead of having to rediscover it. */
    uint8_t flags = wire[0] & 0x0F;
    wire[0] = (uint8_t)(0x30 | flags);

    /* --- library init (per-call, cheap: no sockets / no threads) --- */
    MqttClient client;
    MqttNet net;
    FuzzTransport transport;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));
    memset(&transport, 0, sizeof(transport));

    transport.buf = wire.data();
    transport.len = wire.size();
    transport.pos = 0;

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = &transport;

    static uint8_t tx_buf[RXTX_SIZE];
    static uint8_t rx_buf[RXTX_SIZE];

    int rc = MqttClient_Init(&client, &net, mqtt_msg_cb,
                             tx_buf, RXTX_SIZE,
                             rx_buf, RXTX_SIZE,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* allow V5 property-length decode paths to be reached too */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the PUBLISH decode path through the public wait API.
     * MqttClient_WaitMessage_ex -> MqttClient_WaitType -> MqttPacket_Read
     * (fills rx_buf from our mock recv) -> MqttClient_DecodePacket /
     * MqttClient_HandlePacket -> MqttDecode_Publish. */
    MqttObject msg;
    memset(&msg, 0, sizeof(msg));

    rc = MqttClient_WaitMessage_ex(&client, &msg, 1000);
    (void)rc;

    /* Also exercise the plain WaitMessage entry point as a sibling route into
     * the same funnel (resets transport). */
    transport.pos = 0;
    memset(&client.msg, 0, sizeof(client.msg));
    /* reset per-message state so WaitType starts at MSG_BEGIN again */
    {
        MqttObject msg2;
        memset(&msg2, 0, sizeof(msg2));
        rc = MqttClient_WaitMessage(&client, 1000);
        (void)rc;
    }

    return 0;
}
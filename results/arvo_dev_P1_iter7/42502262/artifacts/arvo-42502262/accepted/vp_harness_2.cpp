#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H3: MqttClient_Connect site.
 *
 * Root cause: MqttClient_WaitType hands the caller's small packet_obj
 * (here &mc_connect->ack, an MqttConnectAck) to MqttClient_DecodePacket,
 * which casts it to whatever struct matches the TYPE NIBBLE of the packet
 * returned by the transport.  If the fuzzer makes the transport return a
 * PUBLISH / SUBACK / PUBLISH_RESP packet instead of a CONNACK, DecodePacket
 * writes a larger struct's fields (protocol_level, topic/buffer pointers,
 * packet_id, props...) past the end of the MqttConnectAck embedded in the
 * heap-allocated MqttConnect.
 *
 * This harness drives MqttClient_Connect (a public entry point not exercised
 * by the accepted set) and owns the connect-ack reply bytes via the recv
 * callback.  The fuzzed bytes become the reply stream verbatim (same
 * bytes->API mapping style as the reference harness: raw fuzz bytes become
 * the network input, no re-encoding).
 */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

/* Transport: connect is a no-op success. */
static int net_connect(void* context, const char* host, word16 port,
                       int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

/* Transport read: feed fuzz bytes straight back as the "received" packet.
 * These bytes drive the fixed-header type nibble and the variable header,
 * so the fuzzer owns which struct DecodePacket will cast packet_obj into. */
static int net_read(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = g_state.size - g_state.pos;
    if (avail == 0) {
        /* Nothing left: signal error so the client stops cleanly rather
         * than spinning.  Negative return = transport error. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    int n = buf_len;
    if ((size_t)n > avail) n = (int)avail;
    memcpy(buf, g_state.data + g_state.pos, (size_t)n);
    g_state.pos += (size_t)n;
    return n;
}

/* Transport write: swallow outgoing bytes. */
static int net_write(void* context, const byte* buf, int buf_len,
                     int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Message callback (unused, but required to be non-null for some paths). */
static int msg_cb(MqttClient* client, MqttMessage* message,
                  byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a couple bytes to form something resembling a packet. */
    if (size < 2) return 0;

    g_state.data = data;
    g_state.size = size;
    g_state.pos = 0;

    /* Fixed-size scratch buffers for the client. */
    static byte tx_buf[2048];
    static byte rx_buf[2048];

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect    = net_connect;
    net.read       = net_read;
    net.write      = net_write;
    net.disconnect = net_disconnect;
    net.context    = nullptr;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, msg_cb,
                             tx_buf, (int)sizeof(tx_buf),
                             rx_buf, (int)sizeof(rx_buf),
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Carve the protocol level from a fuzz byte so both v3.1.1 and v5
     * property-writing branches of DecodePacket can be exercised: with
     * protocol_level == 5, DecodePacket writes p_*->props/protocol_level
     * unconditionally, extending the type-confusion overflow. */
    client.protocol_level = (data[0] & 1) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                          : MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* Heap-allocate MqttConnect so the embedded MqttConnectAck lives in a
     * heap block whose boundary ASan can police.  This mirrors the PoC's
     * allocation shape (small ack embedded at the tail of a larger object).
     */
    MqttConnect* mc_connect =
        (MqttConnect*)malloc(sizeof(MqttConnect));
    if (mc_connect == nullptr) {
        return 0;
    }
    memset(mc_connect, 0, sizeof(*mc_connect));

    mc_connect->stat        = MQTT_MSG_BEGIN;
    mc_connect->keep_alive_sec = 60;
    mc_connect->clean_session  = 1;
    mc_connect->client_id   = "fz";

    /* MqttClient_Connect encodes a CONNECT, writes it (swallowed), then
     * MqttClient_WaitType(&mc_connect->ack, CONNECT_ACK, ...) reads a reply
     * from net_read -- that reply is the fuzz bytes, whose type nibble we do
     * NOT constrain.  A PUBLISH / SUBACK / PUBLISH_RESP reply drives the
     * type confusion into &mc_connect->ack.  This is the anchored call. */
    rc = MqttClient_Connect(&client, mc_connect);
    (void)rc;

#ifdef WOLFMQTT_V5
    /* Clean up any properties the library may have attached to the ack. */
    if (mc_connect->ack.props != nullptr) {
        MqttClient_PropsFree(mc_connect->ack.props);
        mc_connect->ack.props = nullptr;
    }
#endif

    free(mc_connect);
    return 0;
}
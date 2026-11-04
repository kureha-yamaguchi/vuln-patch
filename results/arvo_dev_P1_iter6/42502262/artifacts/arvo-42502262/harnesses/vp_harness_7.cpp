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

/* ---- Simple raw byte feeder for the recv callback ----
 * The reference harness feeds fuzz bytes into the network recv callback so
 * MqttPacket_Read assembles a "received" packet from them; WaitType then decodes
 * that packet into the caller-supplied packet_obj. We keep that mapping: raw
 * fuzz bytes become the broker's reply stream, byte-for-byte, no re-encoding. */

namespace {

struct Harness {
    MqttClient client;
    MqttNet    net;

    const uint8_t* in = nullptr;
    size_t         in_len = 0;
    size_t         in_pos = 0;

    std::vector<uint8_t> tx_buf;
    std::vector<uint8_t> rx_buf;

    int recv(byte* buf, int buf_len) {
        if (buf_len <= 0) return 0;
        if (in_pos >= in_len) {
            /* no more data: emulate a closed/timed-out connection */
            return MQTT_CODE_ERROR_NETWORK;
        }
        size_t avail = in_len - in_pos;
        size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
        memcpy(buf, in + in_pos, n);
        in_pos += n;
        return (int)n;
    }

    int write(const byte* buf, int buf_len) {
        (void)buf;
        /* pretend the full write succeeded so the API proceeds to WaitType */
        return buf_len;
    }
};

static int net_connect_cb(void* context, const char* host, word16 port,
                          int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int net_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    Harness* h = static_cast<Harness*>(context);
    if (!h) return MQTT_CODE_ERROR_NETWORK;
    return h->recv(buf, buf_len);
}

static int net_write_cb(void* context, const byte* buf, int buf_len,
                        int timeout_ms) {
    (void)timeout_ms;
    Harness* h = static_cast<Harness*>(context);
    if (!h) return MQTT_CODE_ERROR_NETWORK;
    return h->write(buf, buf_len);
}

static int net_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb(MqttClient* client, MqttMessage* message, byte msg_new,
                  byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a couple of bytes to form a fixed header for the reply. */
    if (size < 2) {
        return 0;
    }

    Harness* h = new Harness();
    memset(&h->client, 0, sizeof(h->client));
    memset(&h->net, 0, sizeof(h->net));

    /* Feed the raw fuzz bytes straight to the recv callback as the broker's
     * reply stream. This preserves the reference harness's byte-to-API mapping:
     * the first fixed-header byte's type nibble selects which switch case in
     * MqttClient_DecodePacket runs, and we deliberately do NOT clamp it to
     * CONNACK. */
    h->in = data;
    h->in_len = size;
    h->in_pos = 0;

    h->tx_buf.assign(1024, 0);
    h->rx_buf.assign(4096, 0);

    /* Network layer */
    h->net.connect = net_connect_cb;
    h->net.read = net_recv_cb;
    h->net.write = net_write_cb;
    h->net.disconnect = net_disconnect_cb;
    h->net.context = h;

    /* Initialize the client. */
    if (MqttClient_Init(&h->client, &h->net, msg_cb,
                        h->tx_buf.data(), (int)h->tx_buf.size(),
                        h->rx_buf.data(), (int)h->rx_buf.size(),
                        1000 /* cmd_timeout_ms */) != MQTT_CODE_SUCCESS) {
        delete h;
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* v5 enables the protocol_level write and the props decode branch in
     * DecodePacket — the exact branch the root-cause statement calls out.
     * Setting the client protocol level makes p_connect_ack->protocol_level =
     * client->protocol_level execute. */
    h->client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ROUTE: MqttClient_Connect (H5).
     *
     * Allocate the MqttConnect on the heap so that the embedded MqttConnectAck
     * (connect->ack) is a small allocation; WaitType receives &connect->ack as
     * packet_obj with wait_type CONNECT_ACK. If the fuzz-fed reply's type nibble
     * is PUBLISH / SUBACK / a larger struct that the matching logic accepts,
     * DecodePacket casts packet_obj up to that larger struct and its first write
     * (protocol_level / packet_id) lands past the connect->ack allocation --
     * the same unchecked wire-type assumption as the original unsubscribe PoC,
     * reached through a different public entry point. */
    MqttConnect* connect = (MqttConnect*)malloc(sizeof(MqttConnect));
    if (connect == nullptr) {
        delete h;
        return 0;
    }
    memset(connect, 0, sizeof(*connect));

    connect->stat = MQTT_MSG_BEGIN;
    connect->keep_alive_sec = 60;
    connect->clean_session = 1;

    /* Build a minimal CONNECT container so the library starts firmly inside the
     * connect handshake dialect; the client id string is a stable literal so
     * the fuzzer spends its mutations on the broker reply (the recv stream),
     * which is the field that controls the vulnerable branch. */
    static const char kClientId[] = "fuzzcid";
    connect->client_id = kClientId;

#ifdef WOLFMQTT_V5
    connect->protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the connect handshake. On the vulnerable build, a non-CONNACK reply
     * that the matching logic accepts overflows connect->ack inside
     * DecodePacket. On the fixed build this returns a code and execution
     * continues. */
    int rc = MqttClient_Connect(&h->client, connect);
    (void)rc;

#ifdef WOLFMQTT_V5
    /* If any properties were decoded onto the ack object, release them through
     * the public API (never free what the library still owns otherwise). */
    if (connect->ack.props != nullptr) {
        MqttClient_PropsFree(connect->ack.props);
        connect->ack.props = nullptr;
    }
#endif

    free(connect);
    delete h;
    return 0;
}
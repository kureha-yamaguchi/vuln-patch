#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* ------------------------------------------------------------------
 * H3 harness: reach MqttClient_DecodePacket via MqttClient_Connect.
 *
 * The reference harness feeds raw fuzz bytes to the network recv
 * callback, which MqttPacket_Read consumes directly into client->rx_buf.
 * We keep that exact byte->API mapping: the (data,size) buffer *is* the
 * wire stream, handed verbatim to the recv callback, no re-encoding,
 * no length prefix.  We then call MqttClient_Connect so that
 * MqttClient_WaitType waits for a CONNECT_ACK, decoding whatever packet
 * type / length fields the attacker put on the wire into a small
 * MqttConnectAck object -- the H3 sibling of the Unsubscribe crash.
 * ------------------------------------------------------------------ */

namespace {

struct WireFeeder {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* out, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    WireFeeder* f = static_cast<WireFeeder*>(context);
    if (f == nullptr || out == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = (f->pos < f->len) ? (f->len - f->pos) : 0;
    if (avail == 0) {
        /* No more bytes: signal an error so the read loop terminates
         * rather than spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(out, f->buf + f->pos, n);
    f->pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* out, int buf_len,
                      int timeout_ms) {
    (void)context; (void)out; (void)timeout_ms;
    /* Pretend everything was written so the client proceeds to the
     * wait/decode phase. */
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least enough bytes to be a plausible wire stream. */
    if (size < 2) {
        return 0;
    }

    /* The whole input is the wire stream fed to recv, exactly as the
     * reference harness streams bytes to the API. */
    WireFeeder feeder;
    feeder.buf = data;
    feeder.len = size;
    feeder.pos = 0;

    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &feeder;

    /* rx/tx buffers.  Keep rx reasonably sized so MqttPacket_Read can
     * pull a full remaining-length worth of attacker bytes in; the
     * decode-into-fixed-object overflow (H3) is about the *caller*
     * packet_obj (MqttConnectAck) being small, not rx_buf. */
    const int tx_len = 1024;
    const int rx_len = 4096;
    byte* tx_buf = (byte*)malloc(tx_len);
    byte* rx_buf = (byte*)malloc(rx_len);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, tx_len);
    memset(rx_buf, 0, rx_len);

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, tx_len,
                             rx_buf, rx_len,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Carve the protocol level from a controlling byte so mutations can
     * flip between V5 (property parsing in ConnectAck) and V4.  Do NOT
     * clamp it to a "safe" value -- give the full range so the V5
     * property-length trust path is exercised. */
    client.protocol_level = data[0];
#endif

    /* Build the CONNECT request object.  The actual decoded ack type and
     * its length fields come from the wire (our fuzz bytes), so a packet
     * whose type byte / remaining-length violates the fixed-size
     * MqttConnectAck assumption drives the H3 sibling condition. */
    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session  = 1;
    connect.client_id      = "f";        /* static, NUL-terminated */
#ifdef WOLFMQTT_V5
    connect.protocol_level = client.protocol_level;
#endif
    connect.stat = MQTT_MSG_BEGIN;

    /* THE ANCHOR CALL (new route H3):
     * MqttClient_Connect -> MqttClient_WaitType(CONNECT_ACK, &connect.ack)
     * -> MqttPacket_Read (pulls our fuzz wire bytes)
     * -> MqttClient_DecodePacket  (dispatches on attacker type byte)
     * -> MqttDecode_ConnectAck into the fixed-size connect.ack object.
     *
     * This reaches the same DecodePacket frame as the Unsubscribe crash
     * but through a public entry point no accepted harness uses, and
     * with a different, smaller caller packet_obj (MqttConnectAck). */
    rc = MqttClient_Connect(&client, &connect);
    (void)rc;

#ifdef WOLFMQTT_V5
    /* Clean up any properties the decode may have attached, mirroring
     * what the real callers do. */
    if (connect.ack.props != NULL) {
        MqttClient_PropsFree(connect.ack.props);
        connect.ack.props = NULL;
    }
#endif

    free(tx_buf);
    free(rx_buf);
    return 0;
}
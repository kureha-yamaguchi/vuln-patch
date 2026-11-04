#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* H3: MqttDecode_ConnectAck via MqttClient_Connect.
 *
 * Route: MqttClient_Connect -> MqttClient_WaitType(MQTT_PACKET_TYPE_CONNECT_ACK,
 * &connect.ack) -> MqttClient_DecodePacket -> MqttDecode_ConnectAck into a
 * fixed-size MqttConnectAck object. The attacker-controlled type byte and the
 * V5 property-length field drive the per-type decoder to write past the small
 * ack object.
 *
 * We feed the fuzz bytes as the wire response seen by the recv callback
 * (same bytes-to-API mapping as the reference harness: raw input bytes served
 * directly as the received packet stream), and drive MqttClient_Connect so
 * DecodePacket runs against connect.ack.
 */

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

static int fuzz_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = g_state.size - g_state.pos;
    if (avail == 0) {
        /* Signal network error so the client stops looping. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int fuzz_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written so the client proceeds to wait. */
    return buf_len;
}

static int fuzz_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 8) {
        return 0;
    }

    /* Carve a couple of controlling knobs from the head of the input so the
     * fuzzer can steer the V5 property path / protocol level explicitly. The
     * remaining bytes are served as the received packet stream. */
    byte protocol_level = data[0]; /* uncontrolled: full range, incl. MQTT_CONNECT_PROTOCOL_LEVEL_5 */
    byte keep_alive = data[1];
    (void)keep_alive;

    /* Set up the served-response state. We serve the WHOLE input (anchored to
     * the PoC's bytes-to-API mapping) as the recv stream. */
    g_state.data = data;
    g_state.size = size;
    g_state.pos = 0;

    MqttClient client;
    MqttNet net;
    MqttConnect connect;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));
    memset(&connect, 0, sizeof(connect));

    net.connect = fuzz_connect_cb;
    net.read = fuzz_recv_cb;
    net.write = fuzz_write_cb;
    net.disconnect = fuzz_disconnect_cb;
    net.context = nullptr;

    const int BUF_LEN = 1024;
    byte* tx_buf = (byte*)malloc(BUF_LEN);
    byte* rx_buf = (byte*)malloc(BUF_LEN);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, nullptr,
                             tx_buf, BUF_LEN,
                             rx_buf, BUF_LEN,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Give the fuzzer full control of the protocol level so it can select the
     * V5 property-parsing path inside MqttDecode_ConnectAck. */
    client.protocol_level = protocol_level;
#else
    (void)protocol_level;
#endif

    /* Prepare a minimal connect request. The ack object lives inside
     * MqttConnect (connect.ack) and is the fixed-size destination that
     * MqttDecode_ConnectAck writes into. */
    MqttConnect* pConn = &connect;
    pConn->keep_alive_sec = 60;
    pConn->clean_session = 1;
    pConn->client_id = "fz";
#ifdef WOLFMQTT_V5
    pConn->protocol_level = protocol_level;
#endif
    pConn->stat = MQTT_MSG_BEGIN;

    /* Drive the public entry point. MqttClient_Connect will encode the CONNECT
     * (consumed by our write cb), then wait for the CONNECT_ACK, which pulls
     * bytes from our recv cb -> MqttPacket_Read -> MqttClient_DecodePacket ->
     * MqttDecode_ConnectAck into connect.ack. The attacker-chosen type byte in
     * the served stream and the (V5) property length field exercise H3. */
    (void)MqttClient_Connect(&client, &connect);

#ifdef WOLFMQTT_V5
    if (connect.ack.props != nullptr) {
        MqttClient_PropsFree(connect.ack.props);
        connect.ack.props = nullptr;
    }
#endif

    free(tx_buf);
    free(rx_buf);
    return 0;
}
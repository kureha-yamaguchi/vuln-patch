#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = g_state.size - g_state.pos;
    if (avail == 0) {
        /* Signal error to stop the read loop rather than block */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    /* Set up the recv source: the raw fuzz bytes are the incoming packet
       stream, exactly as the reference harness feeds them to MqttPacket_Read
       via the net recv callback. */
    g_state.data = data;
    g_state.size = size;
    g_state.pos = 0;

    static const size_t TX_SIZE = 4096;
    static const size_t RX_SIZE = 4096;

    byte* tx_buf = (byte*)malloc(TX_SIZE);
    byte* rx_buf = (byte*)malloc(RX_SIZE);
    if (tx_buf == NULL || rx_buf == NULL) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, TX_SIZE);
    memset(rx_buf, 0, RX_SIZE);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &client;

    int rc;
    try {
        rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, (int)TX_SIZE,
                             rx_buf, (int)RX_SIZE,
                             1000);
        if (rc != MQTT_CODE_SUCCESS) {
            free(tx_buf);
            free(rx_buf);
            return 0;
        }
    } catch (...) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure the V5 decode branches (props) are enabled so DecodePacket
       dispatches the AUTH/props handling that owns the length-trust bug. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Build the AUTH object the harness hands to MqttClient_Auth.
       The ack/response object is the fixed-size caller buffer that
       DecodePacket decodes the wire AUTH packet into. */
    MqttAuth auth;
    memset(&auth, 0, sizeof(auth));

    /* Carve the controlling fields explicitly from the fuzz bytes and give
       libFuzzer the whole range (no clamping to "safe" reason codes). */
    auth.stat = MQTT_MSG_BEGIN;
#ifdef WOLFMQTT_V5
    auth.reason_code = data[0];     /* raw reason code from the wire-driver */
#endif

    /* Primary route: MqttClient_Auth -> WaitType -> MqttPacket_Read (recv
       serves the fuzz bytes) -> DecodePacket dispatches on the wire packet
       type nibble.  MqttClient_Auth itself first ENCODES/sends the AUTH
       request (which fuzz_write swallows) and then waits for the response,
       at which point the decode of the fuzzed recv stream happens. */
    try {
        rc = MqttClient_Auth(&client, &auth);
        (void)rc;
    } catch (...) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Release any props the decode path allocated into the auth object,
       but only once and only if non-null. */
    try {
        if (auth.props != NULL) {
            MqttClient_PropsFree(auth.props);
            auth.props = NULL;
        }
    } catch (...) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
#endif

    /* Explore a second route with the SAME recv stream: feed the remaining /
       re-wound bytes into WaitMessage, which lets an arbitrary incoming
       packet type reach DecodePacket/HandlePacket through a different public
       entry (sibling route H8), driving the same length-trust assumption on
       whatever packet type the fuzzed bytes declare. */
    g_state.pos = 0;
    MqttObject msg;
    memset(&msg, 0, sizeof(msg));
    try {
        rc = MqttClient_WaitMessage_ex(&client, &msg, 1000);
        (void)rc;
    } catch (...) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    try {
        if (msg.auth.props != NULL) {
            MqttClient_PropsFree(msg.auth.props);
            msg.auth.props = NULL;
        }
    } catch (...) { }
#endif

    free(tx_buf);
    free(rx_buf);
    return 0;
}
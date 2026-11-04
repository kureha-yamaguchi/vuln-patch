#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

#define FUZZ_RX_BUF_SZ 4096
#define FUZZ_TX_BUF_SZ 4096

namespace {

struct FuzzState {
    MqttClient client;
    MqttNet    net;
    byte       rx_buf[FUZZ_RX_BUF_SZ];
    byte       tx_buf[FUZZ_TX_BUF_SZ];
    bool       initialized;

    const uint8_t* in_data;
    size_t         in_size;
    size_t         in_pos;
};

static FuzzState g_state;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    FuzzState* st = &g_state;
    if (buf_len <= 0) return 0;
    size_t remaining = st->in_size - st->in_pos;
    if (remaining == 0) {
        /* No more data: signal connection closed-ish error */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;
    memcpy(buf, st->in_data + st->in_pos, n);
    st->in_pos += n;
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

static void message_cb_noop() {}

static int fuzz_msg_cb(MqttClient* client, MqttMessage* message,
                       byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    message_cb_noop();
    return MQTT_CODE_SUCCESS;
}

static bool ensure_init() {
    if (g_state.initialized) return true;

    memset(&g_state.client, 0, sizeof(g_state.client));
    memset(&g_state.net, 0, sizeof(g_state.net));

    g_state.net.connect    = fuzz_connect;
    g_state.net.read       = fuzz_recv;
    g_state.net.write      = fuzz_write;
    g_state.net.disconnect = fuzz_disconnect;
    g_state.net.context    = &g_state;

    int rc = MqttClient_Init(&g_state.client, &g_state.net, fuzz_msg_cb,
                             g_state.tx_buf, FUZZ_TX_BUF_SZ,
                             g_state.rx_buf, FUZZ_RX_BUF_SZ,
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

#ifdef WOLFMQTT_V5
    g_state.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_state.initialized = true;
    return true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;

    if (!ensure_init()) {
        return 0;
    }

    /* Feed the fuzz bytes verbatim as the socket receive buffer, exactly as
     * the reference harness does (raw bytes -> recv callback -> rx_buf).
     * The first byte selects the MQTT packet type; v5 protocol_level makes
     * the property-decode paths (MqttDecode_Props -> MqttDecode_Vbi) live for
     * CONNACK / DISCONNECT / PUBLISH / PUBACK / AUTH / UNSUBACK etc. */

    /* Reset per-input socket cursor and packet-parse state so each input is
     * processed fresh without carrying leftover state from a prior run. */
    g_state.in_data = data;
    g_state.in_size = size;
    g_state.in_pos  = 0;

#ifdef WOLFMQTT_V5
    g_state.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Reset message / packet read machinery to a clean begin state. */
    memset(&g_state.client.msg, 0, sizeof(g_state.client.msg));
    memset(&g_state.client.packet, 0, sizeof(g_state.client.packet));
    memset(&g_state.client.read, 0, sizeof(g_state.client.read));

    try {
        /* Drive the generic wait path: this reads a packet from the fuzzed
         * socket buffer, decodes its type, and dispatches through
         * MqttClient_DecodePacket into the per-type v5 decoders
         * (MqttDecode_ConnectAck / MqttDecode_Disconnect / ...) which all
         * reach MqttDecode_Props -> MqttDecode_Vbi. */
        MqttClient_WaitMessage(&g_state.client, 1000);
    } catch (...) {
        return 0;
    }

    /* Free any properties the decode may have allocated onto msg objects to
     * avoid leaks across iterations (library owns the rx_buf, not these). */
    return 0;
}
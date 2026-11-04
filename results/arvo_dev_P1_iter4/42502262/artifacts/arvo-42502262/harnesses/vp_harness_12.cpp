#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H6: drive MqttClient_Auth -> MqttClient_WaitType -> MqttClient_DecodePacket
 * with the MQTT_MSG_AUTH case, on a WOLFMQTT_V5 client.
 *
 * Root cause: MqttClient_DecodePacket and the decoders it dispatches to assume
 * client->rx_buf is at least client->packet.buf_len bytes, and that the
 * remaining-length / property-length values parsed from the header fit within
 * the allocated rx buffer. By declaring an AUTH packet whose remaining-length /
 * property-length exceed the (small) rx buffer we allocate, the decode path
 * writes past the end of the heap allocation.
 *
 * The fuzz bytes are fed verbatim into the mock recv so MqttPacket_Read returns
 * them, exactly the way the reference harness turns PoC bytes into received
 * packet data (no re-encoding, no length prefix). We only splice a fixed AUTH
 * fixed-header type nibble (0xF0) as the first byte so the library enters the
 * AUTH branch deterministically; the rest of the header (remaining-length
 * varint, reason code, property length/body) is owned by the fuzzer.
 *
 * NEW ROUTE vs. the accepted set: this reaches the decode region through the
 * MQTT_MSG_AUTH state of MqttClient_WaitType (driven by MqttClient_Auth) with a
 * fuzzer-shaped AUTH packet (type 0xF0), exercising MqttDecode_Auth — a V5-only
 * entry point not covered. The controlling length fields are handed to the
 * fuzzer unclamped.
 */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

/* Mock transport: feed fuzz bytes to MqttPacket_Read, splicing a fixed AUTH
 * fixed-header type nibble so we take the V5 AUTH decode branch. */
static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }

    int produced = 0;

    /* First byte the library ever reads from a packet is the fixed header
     * type/flags byte. Force it to AUTH (0xF0) so the state machine dispatches
     * to the AUTH decode path, matching H6. */
    if (g_state.pos == 0 && produced < buf_len) {
        buf[produced++] = (byte)(MQTT_PACKET_TYPE_AUTH << 4);
        /* consume one fuzz byte so the fuzzer still controls alignment but the
         * header type stays fixed */
        if (g_state.pos < g_state.size) {
            g_state.pos++;
        }
    }

    while (produced < buf_len && g_state.pos < g_state.size) {
        buf[produced++] = (byte)g_state.data[g_state.pos++];
    }

    if (produced == 0) {
        /* Nothing left: terminate the read loop rather than block forever. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    return produced;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend all bytes were written so send paths proceed. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    g_state.data = data;
    g_state.size = size;
    g_state.pos = 0;

    /* Deliberately small rx/tx buffers so that a fuzzer-declared remaining /
     * property length that exceeds the allocation overflows the heap buffer,
     * exactly the assumption the decode path makes. Give the fuzzer control of
     * the exact rx buffer size (within a small window) via the first byte. */
    const size_t rx_size = 16 + (size_t)(data[0] % 48); /* 16..63 */
    const size_t tx_size = 64;

    byte* rx_buf = (byte*)malloc(rx_size);
    byte* tx_buf = (byte*)malloc(tx_size);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, rx_size);
    memset(tx_buf, 0, tx_size);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = nullptr;

    int rc = MqttClient_Init(&client, &net, /*msgCb*/ nullptr,
                             tx_buf, (int)tx_size,
                             rx_buf, (int)rx_size,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Make this a V5 client so the AUTH flow and V5 property decode engage. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Build the AUTH request object. For the AUTH flow to enter WaitType with
     * the MQTT_MSG_AUTH state, we encode a client-initiated AUTH; the ack obj
     * is what gets decoded from the (fuzzer-shaped) received AUTH packet. */
    MqttAuth auth;
    memset(&auth, 0, sizeof(auth));
#ifdef WOLFMQTT_V5
    /* Reason code carved from the fuzz input so the fuzzer can steer the
     * AUTH semantics (re-auth vs continue). Left unclamped by design. */
    auth.reason_code = (byte)data[1];
#endif

    /* Drive the public entry point. On the vulnerable build the decode of the
     * oversized AUTH packet overflows rx_buf; on the fixed build this returns
     * and the fuzzer continues exploring the AUTH route. */
    rc = MqttClient_Auth(&client, &auth);
    (void)rc;

#ifdef WOLFMQTT_V5
    if (auth.props != nullptr) {
        MqttClient_PropsFree(auth.props);
        auth.props = nullptr;
    }
#endif

    free(rx_buf);
    free(tx_buf);
    return 0;
}
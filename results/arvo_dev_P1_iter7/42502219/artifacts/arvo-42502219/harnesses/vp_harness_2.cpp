#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* Feed raw fuzz bytes directly into the network read callback, exactly as the
 * reference harness does: the PoC bytes ARE the bytes of the received packet,
 * no length prefix, no re-encoding. */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FuzzState g_state;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    FuzzState* st = &g_state;
    size_t remain = (st->off <= st->size) ? (st->size - st->off) : 0;
    if (remain == 0) {
        /* No more data: signal error so MqttPacket_Read gives up. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, st->data + st->off, n);
    st->off += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend all bytes were written; we never inspect outgoing data. */
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Library-owned buffers; allocated once (mirrors reference Initialize()). */
static constexpr int kBufSize = 1024;
static byte* g_tx_buf = nullptr;
static byte* g_rx_buf = nullptr;
static bool g_inited = false;

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    if (!g_inited) {
        g_tx_buf = (byte*)malloc(kBufSize);
        g_rx_buf = (byte*)malloc(kBufSize);
        if (!g_tx_buf || !g_rx_buf) {
            /* Can't proceed; leave for next call. */
            return 0;
        }
        g_inited = true;
    }

    /* Set up the state the recv callback will stream from. The PoC's raw bytes
     * become the bytes of the received CONNACK packet, delivered unmodified. */
    g_state.data = data;
    g_state.size = size;
    g_state.off  = 0;

    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &g_state;

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ NULL,
                             g_tx_buf, kBufSize,
                             g_rx_buf, kBufSize,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS)
        return 0;

#ifdef WOLFMQTT_V5
    /* Force protocol level 5 so MqttDecode_ConnectAck decodes properties:
     * this is the controlling precondition for H2. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the connect path. MqttClient_Connect will encode a CONNECT (sent
     * via fuzz_write, discarded), then wait for a CONNECT_ACK which our recv
     * callback supplies from the fuzz bytes. That reaches:
     *   MqttClient_WaitType -> MqttClient_DecodePacket
     *     -> MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi
     *
     * If the first byte's packet-type nibble is 0x20 (CONNECT_ACK) the wait
     * matches and decoding proceeds; the fuzzer owns remain_len, ack flags,
     * return code, props_len VBI and the property payload directly from the
     * streamed bytes. We do NOT clamp any of them. */
    MqttConnect mc_connect;
    memset(&mc_connect, 0, sizeof(mc_connect));
    mc_connect.keep_alive_sec = 60;
    mc_connect.clean_session  = 1;
    mc_connect.client_id      = "f";
#ifdef WOLFMQTT_V5
    mc_connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    (void)MqttClient_Connect(&client, &mc_connect);

#ifdef WOLFMQTT_V5
    /* Free any properties the decode attached to the ack structure so we don't
     * leak across iterations (the library owns rx_buf, not these prop nodes). */
    if (mc_connect.ack.props != NULL) {
        MqttProps_Free(mc_connect.ack.props);
        mc_connect.ack.props = NULL;
    }
#endif

    /* Also exercise a generic WaitMessage pass over fresh fuzz bytes: reset the
     * stream and let the same input take the CONNACK branch (or whatever the
     * packet-type nibble selects) through the WaitType path a second way. */
    g_state.off = 0;
    client.msg.stat = MQTT_MSG_BEGIN;
    (void)MqttClient_WaitMessage(&client, 1000);

#ifdef WOLFMQTT_V5
    /* Clean up any props the message object may hold. */
    if (client.msg.connect_ack.props != NULL) {
        MqttProps_Free(client.msg.connect_ack.props);
        client.msg.connect_ack.props = NULL;
    }
#endif

    return 0;
}
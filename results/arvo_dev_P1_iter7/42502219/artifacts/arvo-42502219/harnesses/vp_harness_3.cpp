#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H2: MqttDecode_ConnectAck (MQTT v5 CONNACK)
 *
 * Route:
 *   LLVMFuzzerTestOneInput
 *     -> MqttClient_Connect (protocol_level = 5)
 *       -> MqttClient_WaitType (waits for CONNECT_ACK)
 *         -> MqttPacket_Read  (net recv callback = our fuzz-backed recv)
 *         -> MqttClient_DecodePacket (type == CONNECT_ACK)
 *           -> MqttDecode_ConnectAck
 *             -> MqttDecode_Vbi (props_len) + MqttDecode_Props
 *
 * The fuzzer owns the CONNACK frame delivered to the recv callback:
 *   0x20 <remain-vbi...> <ack-flags> <return-code> <props-vbi...> <properties...>
 *
 * We splice the fixed CONNACK packet-type nibble (0x20) ourselves so the
 * library takes the CONNACK branch from the start, then hand the rest of the
 * fuzz bytes straight through as the packet body (same mapping the reference
 * harness uses: raw (data,size) handed to the net recv callback, no
 * re-encoding, no length prefix).
 */

namespace {

struct RecvState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

/* Per-input receive source. Not owned by the library. */
RecvState g_recv;

int net_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int net_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t avail = g_recv.size - g_recv.pos;
    if (avail == 0)
        return MQTT_CODE_ERROR_NETWORK; /* no more data to feed */
    size_t n = (size_t)buf_len;
    if (n > avail)
        n = avail;
    memcpy(buf, g_recv.data + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

int net_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything we send goes out fine. */
    return buf_len;
}

int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Library-owned buffers kept alive for the whole process. */
constexpr int kBufSize = 4096;
byte g_tx_buf[kBufSize];
byte g_rx_buf[kBufSize];

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least enough for a trivial CONNACK body to be interesting. */
    if (size < 2)
        return 0;
    if (size > 2048)
        size = 2048;

    /*
     * Build the CONNACK container in-harness:
     *   byte[0] = 0x20  (MQTT_PACKET_TYPE_CONNECT_ACK << 4, flags 0)
     *   byte[1..] = fuzz-controlled remaining length (VBI) + body
     *
     * We keep the PoC byte-to-API mapping: the fuzz bytes become the on-wire
     * packet bytes delivered to the recv callback verbatim. We only force the
     * fixed-header packet-type nibble so the CONNACK decode branch is taken.
     */
    static byte frame[2049];
    frame[0] = (byte)(MQTT_PACKET_TYPE_CONNECT_ACK << 4);
    /* Splice the fuzz bytes (minus the first, which we overwrote with type)
       as the rest of the packet: remaining-length VBI, ack flags, return
       code, props VBI, and the (possibly overlong) property payload. */
    size_t body = size - 1;
    memcpy(frame + 1, data + 1, body);
    size_t frame_len = body + 1;

    g_recv.data = frame;
    g_recv.size = frame_len;
    g_recv.pos  = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = net_connect;
    net.read = net_recv;
    net.write = net_write;
    net.disconnect = net_disconnect;
    net.context = nullptr;

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             g_tx_buf, kBufSize,
                             g_rx_buf, kBufSize,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS)
        return 0;

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "fuzz";
#ifdef WOLFMQTT_V5
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the connect handshake; the ack read comes from our recv callback,
       taking us through MqttClient_WaitType -> MqttClient_DecodePacket ->
       MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi. */
    (void)MqttClient_Connect(&client, &connect);

#ifdef WOLFMQTT_V5
    /* Release any property list the decoder may have attached. */
    if (connect.ack.props != nullptr) {
        MqttProps_Free(connect.ack.props);
        connect.ack.props = nullptr;
    }
#endif

    return 0;
}
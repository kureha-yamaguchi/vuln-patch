#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <string>
#include <vector>

/* The reference harness feeds the fuzz bytes into a Datasource, and the
 * net recv callback pulls raw packet bytes out of that same Datasource.
 * We keep that exact mapping so the recorded PoC (first bytes 40 03 00 ...)
 * flows unchanged into MqttPacket_Read -> MqttClient_DecodePacket.
 *
 * Divergence for H2 (MqttDecode_ConnectAck): instead of driving a generic
 * WaitMessage, we set up the client with protocol_level 5 and issue a
 * MqttClient_Connect, whose MqttClient_WaitType waits for a CONNECT_ACK.
 * The CONNACK body (0x20 ... props VBI ... overlong property) is delivered
 * by the fuzz-backed recv, reaching MqttDecode_ConnectAck -> MqttDecode_Props
 * -> MqttDecode_Vbi along a path the DISCONNECT fix did not harden.
 */

namespace {

struct RecvState {
    fuzzing::datasource::Datasource* ds;
};

static int mqtt_connect_cb(void *context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    RecvState* st = static_cast<RecvState*>(context);
    if (st == nullptr || st->ds == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    /* Pull a chunk of bytes from the fuzz datasource and satisfy the
     * requested read length as closely as we can. MqttPacket_Read reads
     * the header and then the remaining length in separate recv calls, so
     * each call must hand back data from the same fuzz stream. */
    try {
        std::vector<uint8_t> chunk = st->ds->GetData(0, 1, (size_t)buf_len);
        int n = (int)chunk.size();
        if (n > buf_len) n = buf_len;
        if (n <= 0) {
            return MQTT_CODE_ERROR_NETWORK;
        }
        memcpy(buf, chunk.data(), (size_t)n);
        return n;
    } catch ( ... ) {
        return MQTT_CODE_ERROR_NETWORK;
    }
}

static int mqtt_write_cb(void *context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Swallow all writes; we only care about the inbound decode path. */
    return buf_len;
}

static int mqtt_disconnect_cb(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    fuzzing::datasource::Datasource ds(data, size);

    static const int kBufSize = 1024;
    std::vector<byte> tx_buf(kBufSize, 0);
    std::vector<byte> rx_buf(kBufSize, 0);

    RecvState recvState;
    recvState.ds = &ds;

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = &recvState;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), kBufSize,
                             rx_buf.data(), kBufSize,
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

    /* Force v5 so property decoding runs in MqttDecode_ConnectAck. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Build a connect request. The fields other than protocol_level are
     * cosmetic for the CONNACK decode path, but we set up a minimal valid
     * object so MqttClient_Connect runs its encode/wait sequence. */
    std::string client_id = "f";
    try {
        client_id = ds.Get<std::string>();
        if (client_id.empty()) {
            client_id = "f";
        }
    } catch ( ... ) {
        client_id = "f";
    }

    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = client_id.c_str();
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* MqttClient_Connect encodes CONNECT (write swallowed), then waits for
     * CONNECT_ACK, pulling the reply out of the fuzz-backed recv callback.
     * This drives MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi.
     * The fuzzer owns remain_len, ack flags, return code, props_len and the
     * property payload via the recv stream (the recorded PoC first byte 0x20
     * region selects CONNACK; its 0x40 PUBREL byte would exercise the
     * PublishResp sibling instead — both flow through the same decode core). */
    rc = MqttClient_Connect(&client, &connect);
    (void)rc;

    /* Free any properties the library allocated during decode and that it
     * hands back to us (CONNACK props). MqttClient owns the rx buffer, so we
     * do not free that; we only release decoded property lists. */
    if (connect.ack.props != NULL) {
        MqttProps_Free(connect.ack.props);
        connect.ack.props = NULL;
    }

    return 0;
}
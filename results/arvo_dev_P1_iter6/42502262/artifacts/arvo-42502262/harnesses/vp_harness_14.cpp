#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Mock transport fed from the fuzzer's bytes ---------------------------
 * This harness opens the generic-receive route (H3): after a connect handshake
 * we drive MqttClient_WaitMessage_ex, which calls MqttClient_WaitType with
 * wait_type 0/ANY and packet_obj set to a MqttObject.  Whatever packet type
 * the fuzzer pushes over the mock transport is decoded into that object by
 * MqttClient_DecodePacket, exercising the same unchecked wire-type-vs-object
 * assumption as the recorded crash, via an entry point no accepted harness has
 * reached (MqttClient_WaitMessage_ex here combined with a fuzzer-owned pushed
 * packet and MqttClient_Connect handshake). */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

/* The incoming bytes consumed by mqtt_recv come from this cursor. */
static FuzzState g_recv;

int mqtt_connect_cb(void* context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) {
        return 0;
    }
    size_t remain = g_recv.size - g_recv.pos;
    if (remain == 0) {
        /* Nothing left to feed: signal error so the library stops reading. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) {
        n = remain;
    }
    memcpy(buf, g_recv.data + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

int mqtt_write_cb(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Build a minimal CONNACK packet so MqttClient_Connect's WaitType succeeds
 * and the client transitions to connected state before we push the fuzzed
 * packet into WaitMessage_ex. */
static void push_connack(std::vector<uint8_t>& out)
{
    /* CONNACK: type=2 (<<4), remaining length 2, ack flags 0, return code 0 */
    out.push_back((uint8_t)(MQTT_PACKET_TYPE_CONNECT_ACK << 4));
    out.push_back(0x02);
    out.push_back(0x00);
    out.push_back(0x00);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    /* Library global init once. */
    static bool inited = false;
    if (!inited) {
        wolfMQTT_Init();
        inited = true;
    }

    /* Carve a controlling first byte that we also splice into the fuzzed
     * packet's fixed header so the fuzzer starts inside a valid dialect while
     * still owning the full type nibble / remaining length range. */
    const uint8_t ctrl = data[0];

    /* Compose the mock receive stream:
     *   [ CONNACK ] then [ fuzzer-controlled packet(s) ].
     * The remainder of the fuzz input (after our 1 control byte) is spliced
     * verbatim as the pushed packet payload, so the fuzzer owns the type nibble,
     * remaining-length varint and variable header. */
    std::vector<uint8_t> stream;
    push_connack(stream);

    /* Give the fuzzer full control of the first pushed packet's fixed header:
     * byte 0 is the type nibble + flags, taken directly from ctrl. */
    stream.push_back(ctrl);
    /* Append the rest of the fuzz bytes as the packet body / further packets. */
    stream.insert(stream.end(), data + 1, data + size);

    g_recv.data = stream.data();
    g_recv.size = stream.size();
    g_recv.pos = 0;

    /* Allocate client, net, buffers. */
    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = &client;

    const int buf_sz = 1024;
    std::vector<byte> tx_buf(buf_sz, 0);
    std::vector<byte> rx_buf(buf_sz, 0);

    int rc = MqttClient_Init(&client, &net, NULL,
        tx_buf.data(), buf_sz,
        rx_buf.data(), buf_sz,
        1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Pick protocol level from the control byte so both v3.1.1 and v5 branches
     * get exercised; do not clamp it to a safe value. */
    client.protocol_level = (ctrl & 0x01) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                          : MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* Connect handshake: consumes the CONNACK we pushed. */
    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
    connect.client_id = "fuzz";
#ifdef WOLFMQTT_V5
    connect.protocol_level = client.protocol_level;
#endif
    (void)MqttClient_Connect(&client, &connect);

    /* H3 route: generic receive / server-push path.
     * WaitMessage_ex passes a MqttObject with wait_type ANY to WaitType, so
     * DecodePacket switches on whatever wire type the fuzzer pushed next and
     * writes protocol_level / packet_id into the object sized for a different
     * packet type. */
    MqttObject msg;
    memset(&msg, 0, sizeof(msg));

    (void)MqttClient_WaitMessage_ex(&client, &msg, 1000);

    /* Drain a couple more times to drive re-entrant / READ-state paths over
     * remaining fuzz bytes, without clamping the type field. */
    for (int i = 0; i < 2; i++) {
        memset(&msg, 0, sizeof(msg));
        int r = MqttClient_WaitMessage_ex(&client, &msg, 1000);
        if (r < 0) {
            break;
        }
    }

#ifdef WOLFMQTT_V5
    if (msg.publish.props != NULL) {
        MqttClient_PropsFree(msg.publish.props);
    }
#endif

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Mock transport fed from the fuzzer bytes ------------------------- */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

static int mqtt_connect(void* context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

/* recv feeds the fuzzer-controlled bytes straight into the library's rx
 * buffer; this is what lets the library parse an arbitrary incoming packet
 * (type nibble + remaining-length varint + variable header). */
static int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_state.size - g_state.pos;
    if (avail == 0) {
        /* no more bytes: signal network error so library unwinds cleanly */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) {
        n = avail;
    }
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int mqtt_write(void* context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend we wrote everything */
    return buf_len;
}

static int mqtt_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

/* ---- Harness ---------------------------------------------------------- */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least a byte or two to be meaningful. */
    if (size < 2) {
        return 0;
    }

    g_state.data = data;
    g_state.size = size;
    g_state.pos  = 0;

    static const int kBufLen = 1024;
    std::vector<byte> tx_buf(kBufLen);
    std::vector<byte> rx_buf(kBufLen);

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect    = mqtt_connect;
    net.read       = mqtt_recv;
    net.write      = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context    = nullptr;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, nullptr,
        tx_buf.data(), kBufLen,
        rx_buf.data(), kBufLen,
        1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* v5 enables the protocol_level write and props-decode branches, which
     * are part of the root-cause region. Drive that dialect. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#else
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* H3: generic receive / server-push path.
     *
     * MqttClient_WaitMessage_ex calls MqttClient_WaitType with packet_obj set
     * to the user message struct and wait_type ANY, so DecodePacket switches
     * on whatever packet type arrives from the wire. We feed an arbitrary
     * packet (type nibble + remaining length + variable header all under
     * fuzzer control via the recv callback). A mismatch between the object
     * type and the packet-type struct used for the XMEMSET / protocol_level
     * write is unchecked -> this exercises the same unchecked wire-type
     * assumption as the PoC, but via a different public entry point and a
     * different (ANY/0) wait_type and object. */

    MqttObject msg;
    memset(&msg, 0, sizeof(msg));

    /* Drain all fuzzer bytes through one or more WaitMessage calls. Each call
     * consumes a packet; multiple calls let the library step through its
     * stat machine (BEGIN/WAIT/READ/READ_PAYLOAD) across re-entry, which is
     * another controlling field named in the root cause. */
    for (int i = 0; i < 4 && g_state.pos < g_state.size; i++) {
        rc = MqttClient_WaitMessage_ex(&client, &msg, 1000);
        if (rc == MQTT_CODE_ERROR_NETWORK ||
            rc == MQTT_CODE_ERROR_TIMEOUT) {
            break;
        }
#ifdef WOLFMQTT_NONBLOCK
        if (rc == MQTT_CODE_CONTINUE) {
            continue;
        }
#endif
        if (rc < 0) {
            break;
        }
    }

    return 0;
}
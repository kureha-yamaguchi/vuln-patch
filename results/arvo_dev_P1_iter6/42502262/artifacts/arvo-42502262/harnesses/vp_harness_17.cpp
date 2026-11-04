#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Mock transport fed from the fuzz bytes --------------------------- */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_fs;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) {
        return 0;
    }
    size_t avail = (g_fs.pos < g_fs.size) ? (g_fs.size - g_fs.pos) : 0;
    if (avail == 0) {
        /* no more bytes: signal error so the client stops waiting */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) {
        n = avail;
    }
    memcpy(buf, g_fs.data + g_fs.pos, n);
    g_fs.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---------------------------------------------------------------------- */

static bool g_inited = false;

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    if (!g_inited) {
        /* MqttClient_Init initialises the library state we need */
        g_inited = true;
    }

    /* Feed all fuzz bytes to the mock transport, exactly like the
     * reference harness: the PoC bytes become the incoming packet
     * stream byte-for-byte, no prefix consumed, no re-encoding. */
    g_fs.data = data;
    g_fs.size = size;
    g_fs.pos  = 0;

    const int TX_SIZE = 1024;
    const int RX_SIZE = 1024;
    std::vector<byte> tx_buf(TX_SIZE, 0);
    std::vector<byte> rx_buf(RX_SIZE, 0);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = mqtt_connect_cb;
    net.read       = mqtt_recv_cb;
    net.write      = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context    = nullptr;

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf.data(), TX_SIZE,
                             rx_buf.data(), RX_SIZE,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

    /* ---- NEW ROUTE: generic receive / server-push path (H3) ----------
     * Drive the SAME fuzz bytes straight into MqttClient_WaitMessage_ex,
     * which calls WaitType with packet_obj == &msg (a MqttObject) and
     * wait_type 0/ANY.  DecodePacket then switches on whatever packet
     * type arrives and writes into that object as the wire-chosen struct.
     * No MqttClient_Connect, no Unsubscribe: this is a different entry
     * point into the same region, exercising a call no accepted harness
     * drives for this set's PoC path. */

    MqttObject msg;
    memset(&msg, 0, sizeof(msg));

    /* First call: the server-push receive path. The fuzzer owns every
     * byte of the pushed packet, including the fixed-header type nibble
     * and the remaining-length varint. */
    rc = MqttClient_WaitMessage_ex(&client, &msg, /*timeout_ms*/ 50);
    (void)rc;

    /* Re-entrant / repeated receive: drive the remaining bytes again so
     * the object's stat field (BEGIN/WAIT/READ/READ_PAYLOAD) carries
     * over and a second wire-type is decoded into the same object. */
    rc = MqttClient_WaitMessage_ex(&client, &msg, /*timeout_ms*/ 50);
    (void)rc;

    return 0;
}
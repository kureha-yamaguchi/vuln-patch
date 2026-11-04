#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------------------------------------------------------------------ *
 * H6: MqttClient_Auth sibling route into MqttClient_DecodePacket.
 *
 * Root cause: WaitType/HandlePacket/DecodePacket assume the caller's
 * packet_obj has the struct type of whatever the broker actually sent.
 * MqttClient_Auth passes a (small) MqttAuth object to WaitType with
 * wait_type AUTH; if the fuzz-fed reply is a different, larger packet
 * type (CONNACK / PUBLISH / SUBACK / ...), DecodePacket casts the
 * MqttAuth up to the larger struct and its first write runs past the
 * end of the allocation.
 *
 * We drive the AUTH path here. The whole received packet (reply type,
 * remaining length, variable header, v5 props) comes from the fuzz
 * bytes, unclamped, via the mock recv callback. The MqttAuth object is
 * heap-allocated so overflow past its end is detected by ASan.
 * ------------------------------------------------------------------ */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

/* Mock transport callbacks ---------------------------------------- */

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
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = (g_state.pos < g_state.size)
                 ? (g_state.size - g_state.pos) : 0;
    if (avail == 0) {
        /* No more fuzz bytes: signal network error to end the read. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything we send goes out fine. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need a few control bytes plus some reply payload. */
    if (size < 8) {
        return 0;
    }

    /* Carve control bytes (unclamped where they matter). */
    const uint8_t ctl_proto   = data[0]; /* protocol level selector    */
    const uint8_t ctl_reason  = data[1]; /* AUTH reason code to request */
    (void)data[2];
    (void)data[3];

    /* Remaining bytes feed the mock recv as the "received" packet. */
    const uint8_t* payload = data + 4;
    size_t payload_size = size - 4;

    /* ---- per-call client/net setup (cheap; fully reinitialised) ---- */
    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = mqtt_connect_cb;
    net.read       = mqtt_recv_cb;
    net.write      = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context    = NULL;

    /* Buffers for client tx/rx. */
    const int buf_len = 1024;
    std::vector<uint8_t> tx_buf(buf_len, 0);
    std::vector<uint8_t> rx_buf(buf_len, 0);

    int rc = MqttClient_Init(&client, &net,
        /* msg_cb */ NULL,
        tx_buf.data(), buf_len,
        rx_buf.data(), buf_len,
        /* cmd_timeout_ms */ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Choose protocol level from fuzz byte. Keep v5 bias so the AUTH
     * path / props branch is reachable, but let the fuzzer vary it. */
    client.protocol_level = (byte)((ctl_proto & 1)
        ? MQTT_CONNECT_PROTOCOL_LEVEL_5
        : ctl_proto);
#else
    client.protocol_level = (byte)ctl_proto;
#endif

    /* Point the mock recv at the fuzz payload. */
    g_state.data = payload;
    g_state.size = payload_size;
    g_state.pos  = 0;

    /* ---- The anchored sibling route: MqttClient_Auth ----
     * Heap-allocate the small MqttAuth object so an over-write past its
     * end (DecodePacket casting it to a larger struct) is caught. */
    MqttAuth* auth = (MqttAuth*)calloc(1, sizeof(MqttAuth));
    if (auth == NULL) {
        return 0;
    }

    auth->stat = MQTT_MSG_BEGIN;
    /* Reason code field comes from fuzz input (unclamped). */
    auth->reason_code = (MqttAuthReason)ctl_reason;

#ifdef WOLFMQTT_V5
    auth->props = NULL;
#endif

    /* Drive the AUTH exchange. On BEGIN this encodes and "sends" an
     * AUTH, then calls WaitType(&auth, AUTH, ...) which reads the
     * fuzz-fed reply through the mock recv and funnels it into
     * DecodePacket with the MqttAuth object as packet_obj. A reply of
     * any non-AUTH type that WaitType accepts as a match triggers the
     * unchecked cast that is the root cause under test. */
    rc = MqttClient_Auth(&client, auth);
    (void)rc;

#ifdef WOLFMQTT_V5
    /* Release any properties the decode may have allocated onto auth. */
    if (auth->props != NULL) {
        MqttClient_PropsFree(auth->props);
        auth->props = NULL;
    }
#endif

    free(auth);

    return 0;
}
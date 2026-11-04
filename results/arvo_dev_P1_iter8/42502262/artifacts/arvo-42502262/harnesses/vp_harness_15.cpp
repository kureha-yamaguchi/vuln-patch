#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

// ---------------------------------------------------------------------------
// H7: drive MqttClient_Auth() -> MqttClient_WaitType() -> MqttClient_HandlePacket()
//     -> MqttClient_DecodePacket() -> MqttDecode_Auth() on fuzzed recv bytes.
//
// The AUTH branch decodes an AUTH packet with reason code and (V5) property
// lengths read from the wire, trusting that the encoded field lengths fit
// within the actually-received rx_len. This harness feeds (data,size) as the
// recv stream with the first header byte forced to the AUTH nibble so the
// library enters that dialect directly.
// ---------------------------------------------------------------------------

namespace {

// Per-input recv context: serves bytes from the fuzz input to MqttPacket_Read.
struct RecvCtx {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

static RecvCtx g_recv;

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
    if (g_recv.pos >= g_recv.len) {
        /* nothing left: report connection closed so the library stops */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_recv.len - g_recv.pos;
    size_t want = (size_t)buf_len;
    size_t n = (want < avail) ? want : avail;
    memcpy(buf, g_recv.buf + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

int mqtt_write_cb(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* accept all writes */
    return buf_len;
}

int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least the fixed-header minimum and a bit of payload. */
    if (size < 4) {
        return 0;
    }

    /* ----------------------------------------------------------------
     * Build the recv stream in the harness: force the first header byte
     * to the AUTH packet type nibble so DecodePacket dispatches to the
     * AUTH branch, then splice the fuzz bytes into the remaining-length
     * and payload fields where the overflow lives.
     * ---------------------------------------------------------------- */
    std::vector<uint8_t> stream;
    stream.reserve(size + 2);

    /* Fixed header byte 0: AUTH type in high nibble (flags from fuzzer). */
    uint8_t type_flags =
        (uint8_t)((MQTT_PACKET_TYPE_AUTH << 4) | (data[0] & 0x0F));
    stream.push_back(type_flags);

    /* Remaining-length VBI and everything after come straight from the
     * fuzz bytes (no re-encoding): this is what makes the declared field
     * lengths adversarial relative to the bytes we actually deliver. */
    for (size_t i = 1; i < size; i++) {
        stream.push_back(data[i]);
    }

    g_recv.buf = stream.data();
    g_recv.len = stream.size();
    g_recv.pos = 0;

    static const int kBufSize = 1024;

    MqttClient client;
    MqttNet    net;
    std::vector<uint8_t> tx_buf(kBufSize, 0);
    std::vector<uint8_t> rx_buf(kBufSize, 0);

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = mqtt_connect_cb;
    net.read       = mqtt_recv_cb;
    net.write      = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context    = &client;

    int rc;

    try {
        rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), kBufSize,
                             rx_buf.data(), kBufSize,
                             1000 /* cmd_timeout_ms */);
    } catch (...) {
        return 0;
    }
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Build the auth object. MqttClient_Auth waits for an AUTH response,
     * routing the fuzzed recv stream through DecodePacket -> MqttDecode_Auth. */
    MqttAuth auth;
    memset(&auth, 0, sizeof(auth));

    /* Reason code owned by the fuzzer so the decode branch sees arbitrary
     * values for the field it trusts. */
    auth.reason_code = (MqttAuthReason)data[0];

    try {
        rc = MqttClient_Auth(&client, &auth);
        (void)rc;
    } catch (...) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Release any properties the decode allocated (library owns the list;
     * free it the way the project does). */
    try {
        if (auth.props != NULL) {
            MqttClient_PropsFree(auth.props);
            auth.props = NULL;
        }
    } catch (...) {
        return 0;
    }
#endif

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- mock transport state -------------------------------------------- */
namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

/* mock recv: hand the library the fuzz bytes, mimicking a socket that
 * delivers exactly the recorded PoC payload, the same way the reference
 * harness feeds (data,size) into the client's receive path. */
static int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) {
        return 0;
    }
    size_t remaining = g_state.size - g_state.pos;
    if (remaining == 0) {
        /* nothing left; signal error so the client stops rather than spins */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) {
        n = remaining;
    }
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int mqtt_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* pretend the whole packet went out */
    return buf_len;
}

static int mqtt_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least a byte or two to drive anything. */
    if (size < 2) {
        return 0;
    }

    /* ---- carve controlling fields from the front of the input --------
     * The rx buffer is intentionally SMALL so that any remaining-length /
     * property-length that exceeds it (the root-cause assumption) lands past
     * the end of the heap allocation. The fuzzer owns the full range of the
     * declared lengths through the payload bytes. */

    /* first byte selects the rx buffer size (keep it small, 16..271) */
    size_t rx_size = 16 + (size_t)data[0];
    /* second byte selects tx buffer size */
    size_t tx_size = 16 + (size_t)data[1];

    /* The remainder of the input is the "network" payload. Preserve the
     * reference harness mapping: the library pulls these bytes verbatim via
     * recv() and parses them as an on-the-wire packet. We deliberately do NOT
     * re-encode or length-prefix them. */
    const uint8_t* payload = data + 2;
    size_t payload_size = size - 2;

    g_state.data = payload;
    g_state.size = payload_size;
    g_state.pos = 0;

    /* ---- allocate client + buffers ----------------------------------- */
    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect;
    net.read = mqtt_recv;
    net.write = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context = &client;

    std::vector<uint8_t> tx_buf(tx_size);
    std::vector<uint8_t> rx_buf(rx_size);

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), (int)tx_buf.size(),
                             rx_buf.data(), (int)rx_buf.size(),
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Make this a V5 client so the AUTH flow and V5 property decoders are
     * enabled. This is what distinguishes H6 from the PoC's V4 path. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- H6: drive MqttClient_Auth on a V5 client -------------------- *
     * Route: MqttClient_Auth -> MqttClient_WaitType (MQTT_MSG_AUTH case) ->
     * MqttPacket_Read (pulls fuzz bytes via mock recv) ->
     * MqttClient_DecodePacket -> MqttDecode_Auth, all operating on the small
     * rx_buf. A declared remaining-length / property-length larger than
     * rx_size overflows the same buffer that the original crash overflowed,
     * reached through a V5-only public entry the PoC does not exercise. */
    MqttAuth auth;
    memset(&auth, 0, sizeof(auth));
    /* MqttAuth has no protocol_level member; protocol version is taken from
     * client->protocol_level by the decode path. */

    rc = MqttClient_Auth(&client, &auth);
    (void)rc;

#ifdef WOLFMQTT_V5
    if (auth.props != NULL) {
        MqttClient_PropsFree(auth.props);
        auth.props = NULL;
    }
#endif

    return 0;
}
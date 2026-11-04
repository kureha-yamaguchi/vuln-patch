#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* H5: MqttDecode_Auth — MQTT v5 AUTH packet with unchecked props_len.
 *
 * Route-in that no accepted harness uses: MqttClient_Auth() drives
 * MqttClient_WaitType() which reads a packet from the net callback and
 * dispatches it through MqttClient_DecodePacket() -> MqttDecode_Auth()
 * -> MqttDecode_Props() -> MqttDecode_Vbi().
 *
 * We deliver the fuzz bytes as the raw AUTH frame (type 0xF0) through the
 * recv net callback, so the fuzzer owns remain_len, reason code, props_len
 * and the property bytes.
 */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FuzzState g_state;

/* net recv callback: feed the fuzz stream straight into rx_buf */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remain = g_state.size - g_state.off;
    if (remain == 0)
        return MQTT_CODE_ERROR_NETWORK;
    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;
    memcpy(buf, g_state.data + g_state.off, n);
    g_state.off += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* Pretend we wrote everything; AUTH encode happens before the wait. */
    return buf_len;
}

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* persistent library objects, initialized once */
static bool g_inited = false;
static MqttClient g_client;
static MqttNet g_net;
static byte* g_tx_buf = nullptr;
static byte* g_rx_buf = nullptr;
static const int kBufSize = 4096;

static bool ensure_init(void)
{
    if (g_inited)
        return true;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_tx_buf = (byte*)malloc(kBufSize);
    g_rx_buf = (byte*)malloc(kBufSize);
    if (!g_tx_buf || !g_rx_buf)
        return false;

    g_net.connect = fuzz_connect;
    g_net.read = fuzz_recv;
    g_net.write = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context = &g_client;

    int rc = MqttClient_Init(&g_client, &g_net, NULL,
                             g_tx_buf, kBufSize,
                             g_rx_buf, kBufSize,
                             1000 /* timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

    g_inited = true;
    return true;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4)
        return 0;

    if (!ensure_init())
        return 0;

    /* Force v5 so properties are decoded in the AUTH path. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Build the AUTH frame container in the harness: fixed header type nibble
     * 0xF0 (AUTH) + remaining-length VBI + body carved from fuzz bytes.
     *
     * We splice the fuzz bytes into the fields that matter: the fuzzer owns
     * the remaining-length VBI, the reason code, the props_len VBI and the
     * property identifier/length bytes. Byte 0 of the input chooses whether
     * we prepend our own fixed header (anchor variant) or hand the raw bytes
     * straight through (lets the PoC seed drive directly).
     */
    std::vector<uint8_t> frame;

    const uint8_t mode = data[0];
    const uint8_t* body = data + 1;
    size_t body_len = size - 1;

    if ((mode & 0x1) == 0) {
        /* Construct an explicit AUTH frame: 0xF0 <remain-vbi> <body...> */
        frame.push_back(0xF0); /* MQTT_PACKET_TYPE_AUTH << 4, flags 0 */

        /* remaining length comes from fuzz body length but the fuzzer can
         * also inject its own VBI inside the body; we encode the actual
         * remaining count so the fixed-header decode accepts the frame, then
         * let the untrusted props_len inside the body do the damage. */
        uint32_t remain = (uint32_t)body_len;
        /* encode VBI */
        do {
            uint8_t enc = remain & 0x7F;
            remain >>= 7;
            if (remain)
                enc |= 0x80;
            frame.push_back(enc);
        } while (remain);

        frame.insert(frame.end(), body, body + body_len);
    } else {
        /* Pass the raw fuzz bytes directly as the on-wire stream (anchor to
         * the PoC-style delivery; the PoC first byte already selects type). */
        frame.insert(frame.end(), data, data + size);
    }

    /* Point the recv stream at our frame. */
    g_state.data = frame.data();
    g_state.size = frame.size();
    g_state.off = 0;

    /* Reset client receive/packet state so each input starts clean. */
    g_client.msg.stat = MQTT_MSG_BEGIN;
    g_client.packet.stat = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;

    /* Drive the AUTH route: MqttClient_Auth -> WaitType -> DecodePacket ->
     * MqttDecode_Auth -> MqttDecode_Props -> MqttDecode_Vbi. */
    MqttAuth auth;
    memset(&auth, 0, sizeof(auth));
    /* NOTE: _MqttAuth has no protocol_level member; v5 is forced via
     * client->protocol_level above, which DecodePacket/Decode_Auth honor. */
    auth.stat = MQTT_MSG_BEGIN;

    int rc = MqttClient_Auth(&g_client, &auth);
    (void)rc;

    /* Free any properties allocated during decode (library gives ownership
     * of the prop list back to us via the auth object). */
    if (auth.props != NULL) {
        MqttProps_Free(auth.props);
        auth.props = NULL;
    }

    return 0;
}
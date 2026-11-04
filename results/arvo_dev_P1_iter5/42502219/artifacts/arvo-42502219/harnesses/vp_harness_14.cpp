#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* ------------------------------------------------------------------ *
 * H5: MqttDecode_Auth sibling route.
 *
 * The reference harness drives the library through MqttClient_WaitMessage,
 * whose MqttPacket_Read pulls bytes from the network via a recv callback.
 * We replicate that exact byte-to-API mapping: the recv callback hands the
 * raw fuzz bytes (no length prefix, no re-encoding) straight into
 * client->rx_buf, so MqttClient_DecodePacket parses them as a packet.
 *
 * We then explore the AUTH route (MqttClient_Auth -> WaitType ->
 * DecodePacket(AUTH) -> MqttDecode_Auth -> MqttDecode_Vbi/MqttDecode_Props)
 * by driving the same bytes through MqttClient_Auth before the generic
 * WaitMessage call.
 * ------------------------------------------------------------------ */

namespace {

struct FeedCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FeedCtx g_feed;

/* recv: hand fuzz bytes to the library byte-for-byte, same as the
 * reference harness's recv does from its datasource. */
int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;

    if (buf_len <= 0)
        return 0;

    size_t remaining = g_feed.size - g_feed.pos;
    if (remaining == 0) {
        /* No more data: signal error so the read loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remaining)
        n = remaining;

    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Fixed-size buffers for the client. */
#define RXTX_SZ 4096
static byte g_tx_buf[RXTX_SZ];
static byte g_rx_buf[RXTX_SZ];

struct Harness {
    MqttClient client;
    MqttNet    net;
    bool       inited;

    Harness() : inited(false) {}
};

Harness g_h;

void reset_net()
{
    memset(&g_h.net, 0, sizeof(g_h.net));
    g_h.net.connect    = fuzz_connect;
    g_h.net.read       = fuzz_recv;
    g_h.net.write      = fuzz_write;
    g_h.net.disconnect = fuzz_disconnect;
    g_h.net.context    = nullptr;
}

/* (Re)initialise the client fresh for each input so no leftover parse
 * state carries over. We never free/close what the library still owns;
 * MqttClient_Init with the same static buffers is safe to call again. */
bool init_client()
{
    reset_net();
    memset(&g_h.client, 0, sizeof(g_h.client));

    int rc = MqttClient_Init(&g_h.client, &g_h.net,
                             /* msg_cb */ nullptr,
                             g_tx_buf, RXTX_SZ,
                             g_rx_buf, RXTX_SZ,
                             /* cmd_timeout_ms */ 1000);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
    return true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    /* Keep the PoC byte-to-API mapping intact: the whole (data,size) blob
     * is what the recv callback feeds into rx_buf, exactly like the
     * reference harness streams its datasource bytes. No prefix consumed. */

    if (!init_client())
        return 0;

    /* ---- Exploration route: AUTH ------------------------------------ *
     * Drive the same bytes through MqttClient_Auth. On a v5 build this
     * calls MqttClient_WaitType expecting MQTT_PACKET_TYPE_AUTH, which
     * reads from the recv callback (our fuzz bytes) and runs
     * MqttClient_DecodePacket -> MqttDecode_Auth -> MqttDecode_Vbi /
     * MqttDecode_Props. If the fuzzed bytes form an AUTH packet (0xF0...)
     * with an out-of-range props_len, Vbi is handed a wrapped buf_len.   */
#ifdef WOLFMQTT_V5
    {
        g_feed.data = data;
        g_feed.size = size;
        g_feed.pos  = 0;

        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));

        int rc = MqttClient_Auth(&g_h.client, &auth);
        (void)rc;

        /* Clean up any properties the decode allocated. */
        if (auth.props != nullptr) {
            MqttProps_Free(auth.props);
            auth.props = nullptr;
        }
    }
#endif

    /* ---- Anchor route: generic WaitMessage -------------------------- *
     * Re-run the same bytes through the generic wait path the reference
     * harness uses, so the recorded PoC (a DISCONNECT packet) is parsed
     * the same way it was for the original crash. Re-init to clear any
     * state the AUTH attempt left behind.                                */
    if (!init_client())
        return 0;

    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos  = 0;

    int rc = MqttClient_WaitMessage(&g_h.client, 1000);
    (void)rc;

    /* Free any properties left on the client's message object, if the
     * field exists and was populated. We touch only members we can see
     * declared; to stay safe we do not poke into unknown unions and let
     * the next init_client() memset handle residual state. */

    return 0;
}
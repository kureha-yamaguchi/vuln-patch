#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Per-input stream state fed to the recv callback. */
struct FuzzStream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzStream g_stream;

/* Network callbacks -------------------------------------------------------- */

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;

    size_t remaining = g_stream.size - g_stream.pos;
    if (remaining == 0) {
        /* No more data: signal error so the client stops waiting. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remaining)
        n = remaining;

    memcpy(buf, g_stream.data + g_stream.pos, n);
    g_stream.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Library objects, initialised once. --------------------------------------- */

static MqttClient g_client;
static MqttNet    g_net;
static byte*      g_tx_buf = nullptr;
static byte*      g_rx_buf = nullptr;
static int        g_inited = 0;

#define FUZZ_BUF_SIZE 1024

static int ensure_init(void)
{
    if (g_inited)
        return 1;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = fuzz_connect;
    g_net.read       = fuzz_recv;
    g_net.write      = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context    = nullptr;

    g_tx_buf = (byte*)malloc(FUZZ_BUF_SIZE);
    g_rx_buf = (byte*)malloc(FUZZ_BUF_SIZE);
    if (g_tx_buf == nullptr || g_rx_buf == nullptr)
        return 0;

    int rc = MqttClient_Init(&g_client, &g_net, nullptr,
                             g_tx_buf, FUZZ_BUF_SIZE,
                             g_rx_buf, FUZZ_BUF_SIZE,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return 0;

    g_inited = 1;
    return 1;
}

/* Fuzz entry point --------------------------------------------------------- */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    if (!ensure_init())
        return 0;

    /* Reset per-input network stream state.
     * We stream the raw fuzz bytes to the recv callback exactly as the
     * reference harness does (no re-encoding, no length prefix): the first
     * byte is the fixed-header type/flags nibble, the rest the packet body.
     * This keeps the PoC's byte-to-API mapping intact.                     */
    g_stream.data = data;
    g_stream.size = size;
    g_stream.pos  = 0;

    /* MQTT v5 so that properties are decoded (prop_len path).
     * The packet type nibble in data[0] selects which MqttDecode_* runs.
     * A 0x3x byte routes into MqttDecode_Publish (this harness's assigned
     * site, H3); mutation is free to reach PUBLISH, DISCONNECT, PUBACK,
     * CONNACK, SUBACK, AUTH, etc. via the same path.                      */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Reset the message/packet state so each input starts a fresh decode.
     * client->msg is an MqttObject union; its first member carries the
     * MqttMsgStat used by MqttClient_WaitType.  Zero the whole union so no
     * stale pointers (props lists, payload pointers) survive between runs.
     * This also means we never hand MqttProps_Free a wild pointer.         */
    memset(&g_client.msg, 0, sizeof(g_client.msg));

    /* Reset packet bookkeeping that WaitType/WaitMessage consult. */
    g_client.packet.stat    = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;

    /* Drive a full receive+decode cycle through the public API.
     * This walks:
     *   MqttClient_WaitMessage
     *     -> MqttClient_WaitMessage_ex
     *       -> MqttClient_WaitType
     *         -> MqttPacket_Read        (consumes our streamed bytes)
     *         -> MqttClient_DecodePacket
     *           -> MqttDecode_Publish / _Disconnect / _PublishResp / ...
     *             -> MqttDecode_Props -> MqttDecode_Vbi  (crash region)
     */
    (void)MqttClient_WaitMessage(&g_client, 1000);

    /* NOTE: deliberately no MqttProps_Free here.  We do not know which union
     * member was decoded, and freeing the wrong member's `props` pointer
     * treats non-pointer data as a list (harness misuse / own SEGV).  The
     * next input's memset clears any allocated-but-leaked list; the tiny
     * bounded leak is acceptable for a fuzz harness and avoids false
     * crashes.                                                             */

    return 0;
}
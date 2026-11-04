#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Fuzzer-driven network feed ---- */
static const uint8_t* g_data = nullptr;
static size_t g_size = 0;
static size_t g_pos = 0;

static int fuzz_connect(void *context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    if (g_pos >= g_size)
        return MQTT_CODE_ERROR_NETWORK; /* no more data -> stop the read loop */

    size_t avail = g_size - g_pos;
    size_t n = (size_t)buf_len;
    if (n > avail)
        n = avail;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return (int)n;
}

static int fuzz_write(void *context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len; /* pretend all written */
}

static int fuzz_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- Persistent library state ---- */
static bool g_inited = false;
static MqttClient g_client;
static MqttNet g_net;
static byte g_tx_buf[4096];
static byte g_rx_buf[4096];

static void do_init(void)
{
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect = fuzz_connect;
    g_net.read = fuzz_recv;
    g_net.write = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context = nullptr;

    MqttClient_Init(&g_client, &g_net, NULL,
                    g_tx_buf, (int)sizeof(g_tx_buf),
                    g_rx_buf, (int)sizeof(g_rx_buf),
                    1000);

    g_inited = true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return 0;

    if (!g_inited)
        do_init();

    /* ---- Carve a mode selector so later variants explore distinct routes.
       Use the first byte, which in the PoC is the packet type byte (0x40).
       We keep that same byte flowing into the recv stream below, so the
       byte-to-API mapping of the reference harness is preserved: the raw
       input bytes are what the library reads off the wire. ---- */

    /* Reset per-input network feed to the full raw input. */
    g_data = data;
    g_size = size;
    g_pos = 0;

    /* Reset client decode/message state so each input starts fresh.
       Members below are confirmed by the struct definitions used by the
       reference harness. */
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5; /* take v5 property path */
#endif

    /* Reset the message object and packet parse state. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    memset(&g_client.packet, 0, sizeof(g_client.packet));
    g_client.read.pos = 0;
    g_client.read.len = 0;

    /* ---- Primary route (anchor): drive the raw bytes through the generic
       wait path, exactly like the reference harness. The PoC's first byte
       selects the packet type (PUBLISH family / DISCONNECT / etc.), so a
       0x30-family PUBLISH packet reaches MqttDecode_Publish -> MqttDecode_Props.
       We do NOT re-encode: the raw (data,size) are returned verbatim by recv. */
    int rc = MqttClient_WaitMessage(&g_client, 1000);
    (void)rc;

    /* Clean up any properties the decode may have allocated so we do not
       leak across iterations. The message union's publish/disconnect/etc.
       all carry a props pointer at a packet-specific offset; freeing via
       the known public API on the active sub-struct. We conservatively try
       the publish props since this harness targets the PUBLISH route. */
#ifdef WOLFMQTT_V5
    if (g_client.msg.publish.props != NULL) {
        MqttProps_Free(g_client.msg.publish.props);
        g_client.msg.publish.props = NULL;
    }
    if (g_client.msg.disconnect.props != NULL) {
        MqttProps_Free(g_client.msg.disconnect.props);
        g_client.msg.disconnect.props = NULL;
    }
    if (g_client.msg.connect_ack.props != NULL) {
        MqttProps_Free(g_client.msg.connect_ack.props);
        g_client.msg.connect_ack.props = NULL;
    }
#endif

    return 0;
}
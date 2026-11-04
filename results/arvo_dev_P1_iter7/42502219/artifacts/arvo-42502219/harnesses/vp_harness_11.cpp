#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Per-input network stream state: the recv callback serves bytes
 * straight from the fuzz input, exactly like the reference harness
 * feeds the fuzz bytes into the net recv path. */
struct StreamState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static StreamState g_stream;

/* ---- Net callbacks ---- */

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
    StreamState* s = &g_stream;
    if (s->pos >= s->size) {
        /* No more data: emulate a read error so the client stops. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = s->size - s->pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, s->data + s->pos, n);
    s->pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- One-time client setup ---- */

struct Harness {
    MqttClient client;
    MqttNet net;
    byte tx_buf[2048];
    byte rx_buf[2048];
    bool inited;
};

static Harness g_h;

static bool ensure_init(void)
{
    if (g_h.inited)
        return true;

    memset(&g_h.client, 0, sizeof(g_h.client));
    memset(&g_h.net, 0, sizeof(g_h.net));

    g_h.net.connect = fuzz_connect;
    g_h.net.read = fuzz_recv;
    g_h.net.write = fuzz_write;
    g_h.net.disconnect = fuzz_disconnect;
    g_h.net.context = &g_h;

    int rc = MqttClient_Init(&g_h.client, &g_h.net,
                             NULL /* msg cb */,
                             g_h.tx_buf, (int)sizeof(g_h.tx_buf),
                             g_h.rx_buf, (int)sizeof(g_h.rx_buf),
                             1000 /* cmd timeout */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    /* v5 so that property decoding runs for PUBLISH/DISCONNECT/etc. */
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_h.inited = true;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!ensure_init())
        return 0;

    /* Reset per-input stream and message/packet decode state so the
     * client re-reads a fresh packet from the start of the fuzz input,
     * exactly as the reference harness streams the fuzz bytes into recv. */
    g_stream.data = data;
    g_stream.size = size;
    g_stream.pos  = 0;

    /* Reset the decode state machine so WaitMessage begins a new read.
     * (Do NOT free client->msg union members ourselves — the library
     * owns them; freeing overlapping union data was prior misuse.) */
    memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));
    memset(&g_h.client.packet, 0, sizeof(g_h.client.packet));
    g_h.client.read.pos = 0;
    g_h.client.read.total = 0;

#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Anchor: drive the raw fuzz bytes through the public wait path.
     * MqttClient_WaitMessage -> WaitMessage_ex -> WaitType ->
     * MqttPacket_Read (via recv) -> MqttClient_DecodePacket ->
     * MqttDecode_Publish / MqttDecode_Disconnect / ... -> MqttDecode_Props
     * -> MqttDecode_Vbi.  The packet type nibble in the first byte of
     * the fuzz input selects which decoder (and thus which sibling site)
     * is exercised -- H3 PUBLISH among them. */
    (void)MqttClient_WaitMessage(&g_h.client, 100);

    /* The library owns anything allocated into client->msg; do not free
     * it here.  Leaving it to be overwritten / reset on the next call. */
    return 0;
}
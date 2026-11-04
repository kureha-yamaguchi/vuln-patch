#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* ---- Mock network: serves bytes from an in-memory stream ---- */
struct StreamCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static StreamCtx g_stream;

static int h7_connect(void *context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int h7_read(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    StreamCtx* s = static_cast<StreamCtx*>(context);
    if (buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = s->size - s->pos;
    if (avail == 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, s->data + s->pos, n);
    s->pos += n;
    return (int)n;
}

static int h7_write(void *context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int h7_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- Global client state, initialized once ---- */
static bool g_inited = false;
static MqttClient g_client;
static MqttNet g_net;
static byte* g_tx_buf = nullptr;
static byte* g_rx_buf = nullptr;

#define H7_TX_SIZE 1024
#define H7_RX_SIZE 1024

static bool h7_init(void)
{
    if (g_inited) {
        return true;
    }

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_tx_buf = (byte*)malloc(H7_TX_SIZE);
    g_rx_buf = (byte*)malloc(H7_RX_SIZE);
    if (g_tx_buf == nullptr || g_rx_buf == nullptr) {
        return false;
    }

    g_net.connect    = h7_connect;
    g_net.read       = h7_read;
    g_net.write      = h7_write;
    g_net.disconnect = h7_disconnect;
    g_net.context    = &g_stream;

    int rc = MqttClient_Init(&g_client, &g_net, NULL,
                             g_tx_buf, H7_TX_SIZE,
                             g_rx_buf, H7_RX_SIZE,
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

    g_inited = true;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (!h7_init()) {
        return 0;
    }

    if (size < 1) {
        return 0;
    }

    /* Force the v5 property path so MqttDecode_Props is taken. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /*
     * H7: MQTT v5 DISCONNECT with an inflated remaining-length VBI that claims
     * more bytes than were actually delivered into rx_buf.
     *
     * Container we emit:
     *   [0] = 0xE0  (DISCONNECT fixed-header type byte)
     *   [1..] = remaining-length VBI  -> CARVED FROM FUZZ BYTES (unclamped)
     *   then  = reason code + property-length VBI + property bytes,
     *           all taken from the fuzz payload.
     *
     * The library reads at most rx_buf_len bytes from the network; by letting
     * the fuzzer own the remaining-length VBI, we can make remain_len exceed
     * the bytes actually present in rx_buf, desynchronising rx_payload from the
     * true buffer end so the properties Vbi over-reads.
     */

    byte pkt[512];
    size_t p = 0;

    pkt[p++] = 0xE0; /* DISCONNECT */

    /* Carve the remaining-length VBI explicitly from the first fuzz bytes.
     * Encode as 1-4 byte VBI exactly as given by the fuzzer so it can produce
     * any value including ones larger than the payload actually supplied. */
    size_t carve = 0;
    /* first byte: how many VBI bytes to emit (1..4) and the low bits */
    size_t rl_bytes = (data[carve] % 4) + 1;
    carve++;

    for (size_t i = 0; i < rl_bytes && p < sizeof(pkt); i++) {
        byte b;
        if (carve < size) {
            b = data[carve++];
        } else {
            b = 0x00;
        }
        if (i < rl_bytes - 1) {
            b |= 0x80; /* continuation bit for all but last */
        } else {
            b &= 0x7F; /* final VBI byte clears continuation */
        }
        pkt[p++] = b;
    }

    /* Splice the remaining fuzz bytes as the DISCONNECT body (reason code,
     * property-length VBI, properties). */
    while (carve < size && p < sizeof(pkt)) {
        pkt[p++] = data[carve++];
    }

    /* Serve this crafted packet through the mock network. */
    g_stream.data = pkt;
    g_stream.size = p;
    g_stream.pos  = 0;

    /* Reset per-call client packet/message state so each input is clean. */
    g_client.msg.stat = MQTT_MSG_BEGIN;
    memset(&g_client.packet, 0, sizeof(g_client.packet));

    /* Drive into MqttClient_WaitType -> MqttClient_DecodePacket ->
     * MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi. */
    (void)MqttClient_WaitMessage(&g_client, 1000);

    /* Free any properties the decode may have allocated onto the message. */
    if (g_client.msg.disconnect.props != NULL) {
        MqttProps_Free(g_client.msg.disconnect.props);
        g_client.msg.disconnect.props = NULL;
    }

    return 0;
}
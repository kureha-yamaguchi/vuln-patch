#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* ------------------------------------------------------------------ *
 * This harness opens a NEW ROUTE into MqttDecode_Vbi / MqttDecode_Props
 * via MqttClient_WaitMessage -> MqttClient_WaitType -> MqttClient_DecodePacket.
 *
 * It keeps the reference harness's byte-to-API mapping exactly: the raw
 * fuzz bytes are the network stream delivered to the client's recv
 * callback, unmodified, no length prefix, no re-encoding. The packet
 * type nibble that the PoC supplies (and that the fuzzer mutates) selects
 * which MqttDecode_* runs, so PUBLISH (H3), PUBACK/PUBREC/PUBREL/PUBCOMP,
 * CONNACK, SUBACK, AUTH and DISCONNECT are all reachable from the same
 * byte stream.
 * ------------------------------------------------------------------ */

#define FUZZ_RX_BUF_SZ 1024
#define FUZZ_TX_BUF_SZ 1024

struct Harness {
    MqttClient client;
    MqttNet    net;
    byte       rx_buf[FUZZ_RX_BUF_SZ];
    byte       tx_buf[FUZZ_TX_BUF_SZ];

    const uint8_t* data;
    size_t         size;
    size_t         pos;
    bool           inited;
};

static Harness g_h;

/* -------- network callbacks: stream raw fuzz bytes into the client -- */

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    Harness* h = static_cast<Harness*>(context);
    if (h == NULL) return MQTT_CODE_ERROR_NETWORK;
    if (buf_len <= 0) return 0;

    size_t avail = (h->pos < h->size) ? (h->size - h->pos) : 0;
    if (avail == 0) {
        /* No more bytes: signal error so the read loop stops. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, h->data + h->pos, n);
    h->pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend we wrote everything. */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* message callback (not important for decode path) */
static int fuzz_msg_cb(MqttClient* client, MqttMessage* message,
                       byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

static bool init_once(void)
{
    if (g_h.inited) return true;

    memset(&g_h.client, 0, sizeof(g_h.client));
    memset(&g_h.net, 0, sizeof(g_h.net));

    g_h.net.connect    = fuzz_connect;
    g_h.net.read       = fuzz_recv;
    g_h.net.write      = fuzz_write;
    g_h.net.disconnect = fuzz_disconnect;
    g_h.net.context    = &g_h;

    int rc = MqttClient_Init(&g_h.client, &g_h.net, fuzz_msg_cb,
                             g_h.tx_buf, FUZZ_TX_BUF_SZ,
                             g_h.rx_buf, FUZZ_RX_BUF_SZ,
                             1000 /* timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

    g_h.inited = true;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2) return 0;
    if (!init_once()) return 0;

    /* Force MQTT v5 so the property-decoding paths (Vbi/Props) run. */
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Set up the raw byte stream delivered to recv -- exactly the fuzz
     * bytes, no re-encoding, no prefix. The packet type nibble in the
     * stream selects which MqttDecode_* decoder runs. */
    g_h.data = data;
    g_h.size = size;
    g_h.pos  = 0;

    /* Reset per-call client packet/message state so each input starts a
     * fresh decode (do NOT touch any props pointers -- the library owns
     * and frees those). */
    memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));
    memset(&g_h.client.packet, 0, sizeof(g_h.client.packet));
    g_h.client.read.pos = 0;
    g_h.client.read.len = 0;
    g_h.client.write.pos = 0;
    g_h.client.write.len = 0;
    g_h.client.flags = 0;

    /* Clear the receive buffer so stale property data from a previous
     * iteration cannot be mistaken for live decode state. */
    memset(g_h.rx_buf, 0, FUZZ_RX_BUF_SZ);

    /* Drive the decode region: this runs
     *   MqttClient_WaitMessage
     *     -> MqttClient_WaitMessage_ex
     *       -> MqttClient_WaitType
     *         -> MqttPacket_Read        (reads our raw stream)
     *         -> MqttClient_DecodePacket
     *           -> MqttDecode_Publish / PublishResp / ConnectAck /
     *              SubscribeAck / Auth / Disconnect  (per type nibble)
     *             -> MqttDecode_Props -> MqttDecode_Vbi
     */
    (void)MqttClient_WaitMessage(&g_h.client, 1000);

    /* Do NOT free client->msg.*.props here: the WaitType/HandlePacket
     * path owns those allocations and the union aliasing made earlier
     * cleanup attempts crash on non-pointer data. Leaving ownership with
     * the library (and zeroing msg at the top of each iteration) avoids
     * harness-induced faults while still exercising the decode path. */

    return 0;
}
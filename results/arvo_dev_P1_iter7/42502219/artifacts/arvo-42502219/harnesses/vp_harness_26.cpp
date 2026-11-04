#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Global state for the fuzz "network" stream. The recv callback drains
 * the fuzz bytes into the client's rx buffer, exactly like the reference
 * harness streams its generated packet bytes through its recv callback. */
struct FuzzState {
    MqttClient client;
    MqttNet    net;
    const uint8_t* data;
    size_t         size;
    size_t         pos;
    uint8_t*       tx_buf;
    uint8_t*       rx_buf;
    int            tx_len;
    int            rx_len;
    int            inited;
};

static FuzzState g_s;

/* recv: feed fuzz bytes to the library, byte-for-byte, no re-encoding. */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_s.pos < g_s.size) ? (g_s.size - g_s.pos) : 0;
    if (avail == 0) {
        /* no more data: signal error so the read loop terminates */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_s.data + g_s.pos, n);
    g_s.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len;
}

static int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb(MqttClient* client, MqttMessage* msg, byte msg_new, byte msg_done)
{
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

static const int BUF_SZ = 1024;

static int ensure_init(void)
{
    if (g_s.inited) return 0;

    memset(&g_s.client, 0, sizeof(g_s.client));
    memset(&g_s.net, 0, sizeof(g_s.net));

    g_s.tx_buf = (uint8_t*)malloc(BUF_SZ);
    g_s.rx_buf = (uint8_t*)malloc(BUF_SZ);
    if (!g_s.tx_buf || !g_s.rx_buf) return -1;
    g_s.tx_len = BUF_SZ;
    g_s.rx_len = BUF_SZ;

    g_s.net.connect    = fuzz_connect;
    g_s.net.read       = fuzz_recv;
    g_s.net.write      = fuzz_write;
    g_s.net.disconnect = fuzz_disconnect;
    g_s.net.context    = &g_s;

    int rc = MqttClient_Init(&g_s.client, &g_s.net, msg_cb,
                             g_s.tx_buf, g_s.tx_len,
                             g_s.rx_buf, g_s.rx_len,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) return -1;

    g_s.inited = 1;
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2) return 0;
    if (ensure_init() != 0) return 0;

    /* Reset per-input stream state */
    g_s.data = data;
    g_s.size = size;
    g_s.pos  = 0;

    /* MQTT v5 so that property blocks are decoded in the decoders.
     * This is the controlling flag the root-cause statement names
     * (props are only decoded for protocol_level == 5). */
    g_s.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Reset the message/packet state machine so WaitMessage starts fresh.
     * client->msg is a union of per-packet-type objects; every one of them
     * has an MqttMsgStat (MqttMsgStat is itself the enum stored at the top
     * of each object). Zeroing the whole msg union gives MQTT_MSG_BEGIN (0)
     * and clears any stale props pointers so the library owns/frees them. */
    memset(&g_s.client.msg, 0, sizeof(g_s.client.msg));

    /* Reset packet bookkeeping; buf_len gets set from the read length. */
    g_s.client.packet.buf_len = 0;
    g_s.client.packet.stat    = MQTT_PK_BEGIN;

    /* Drive the public entry point. The fuzzed bytes are streamed verbatim
     * through the recv callback into client->rx_buf, then decoded. The packet
     * type nibble in the first byte selects which MqttDecode_* runs
     * (PUBLISH 0x3x, DISCONNECT 0xEx, PUBACK/REC/REL/COMP 0x4x-0x7x,
     * SUBACK 0x9x, CONNACK 0x2x, AUTH 0xFx), so mutation explores the
     * whole sibling family (H1..H9) that calls MqttDecode_Props/Vbi. */
    (void)MqttClient_WaitMessage(&g_s.client, 1000);

    /* Do NOT free client->msg.*.props ourselves: the library owns those
     * pointers and will reuse/free them. Freeing them here was the earlier
     * self-inflicted SEGV. Leave ownership with the library. */

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Global harness state: the network stream is just the raw fuzz bytes,
 * fed to the library through the recv callback, exactly as the reference
 * harness does (no container, no re-encoding, no length prefix). */
struct Harness {
    MqttClient client;
    MqttNet    net;
    byte*      tx_buf;
    byte*      rx_buf;
    int        tx_size;
    int        rx_size;

    const uint8_t* stream;
    size_t         stream_len;
    size_t         stream_pos;
};

static Harness g_h;
static bool g_init = false;

#define RX_BUF_SIZE 1024
#define TX_BUF_SIZE 1024

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    Harness* h = static_cast<Harness*>(context);
    if (h == NULL || buf == NULL || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = (h->stream_pos <= h->stream_len)
                        ? (h->stream_len - h->stream_pos) : 0;
    if (remain == 0) {
        /* No more data: signal network error so WaitMessage returns. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, h->stream + h->stream_pos, n);
    h->stream_pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the write succeeded fully. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Message callback invoked by the client for incoming publishes. */
static int msg_cb(MqttClient* client, MqttMessage* message,
                  byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

static bool initialize_once(void)
{
    memset(&g_h, 0, sizeof(g_h));

    g_h.rx_size = RX_BUF_SIZE;
    g_h.tx_size = TX_BUF_SIZE;
    g_h.rx_buf = (byte*)malloc(g_h.rx_size);
    g_h.tx_buf = (byte*)malloc(g_h.tx_size);
    if (g_h.rx_buf == NULL || g_h.tx_buf == NULL) {
        return false;
    }

    memset(&g_h.net, 0, sizeof(g_h.net));
    g_h.net.connect    = mqtt_connect_cb;
    g_h.net.read       = mqtt_recv_cb;
    g_h.net.write      = mqtt_write_cb;
    g_h.net.disconnect = mqtt_disconnect_cb;
    g_h.net.context    = &g_h;

    int rc = MqttClient_Init(&g_h.client, &g_h.net, msg_cb,
                             g_h.tx_buf, g_h.tx_size,
                             g_h.rx_buf, g_h.rx_size,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0) {
        return 0;
    }

    if (!g_init) {
        if (!initialize_once()) {
            return 0;
        }
        g_init = true;
    }

    MqttClient* client = &g_h.client;

    /* Point the net recv callback at the raw fuzz bytes. This preserves the
     * reference harness's bytes-to-API mapping: the whole (data,size) buffer
     * IS the incoming network packet stream, consumed by MqttPacket_Read via
     * the recv callback, with no container, prefix or re-encoding. */
    g_h.stream     = data;
    g_h.stream_len = size;
    g_h.stream_pos = 0;

    /* Drive the MQTT v5 decode path. The packet type nibble in data[0]
     * selects which MqttDecode_* branch runs; for a 0x3x first byte the
     * library takes MqttDecode_Publish (H3). The fuzzer owns that nibble,
     * the QoS flag bits, the topic length, packet id, the props VBI and the
     * property bytes, so it can steer the overlong STRING/BINARY property
     * past the end of the received data. */
    client->protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Reset per-call message/packet state so the union is clean and we do
     * not re-enter a half-decoded state from a previous input. The msg
     * field is an MqttObject union; its first member's stat sits at offset 0
     * for all members, so zeroing the whole union resets MqttMsgStat. */
    memset(&client->msg, 0, sizeof(client->msg));
    client->packet.stat = MQTT_PK_BEGIN;
    client->packet.buf_len = 0;
    client->read.pos = 0;
    client->read.len = 0;
    client->write.pos = 0;
    client->write.len = 0;

    /* Primary route: drive the fuzz bytes through the public blocking wait
     * path, which runs MqttPacket_Read -> MqttClient_DecodePacket ->
     * MqttDecode_Publish (for a PUBLISH frame) -> MqttDecode_Props ->
     * MqttDecode_Vbi. This is the H3 sibling route. */
    int rc = MqttClient_WaitMessage(client, 100 /* timeout_ms */);
    (void)rc;

    /* The library owns client->msg and its props list; do NOT free it
     * ourselves (that previously caused a spurious SEGV in MqttProps_Free
     * by treating overlapping union data as a property list). The decode
     * paths manage ownership internally. */

    return 0;
}
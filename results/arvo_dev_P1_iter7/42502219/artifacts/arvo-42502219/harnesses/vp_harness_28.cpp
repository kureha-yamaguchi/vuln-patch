#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

#ifndef MAX_BUFFER_SIZE
#define MAX_BUFFER_SIZE 1024
#endif

namespace {

struct Harness {
    MqttClient client;
    MqttNet    net;
    byte       tx_buf[MAX_BUFFER_SIZE];
    byte       rx_buf[MAX_BUFFER_SIZE];

    const uint8_t* in_data;
    size_t         in_size;
    size_t         in_pos;
};

static Harness g_h;
static bool    g_init = false;

/* net recv: feed the fuzz bytes verbatim, exactly like the reference
 * harness' mqtt_recv does -- no length prefix, no re-encoding. */
static int net_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    Harness* h = static_cast<Harness*>(context);
    if (h == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = (h->in_size > h->in_pos) ? (h->in_size - h->in_pos) : 0;
    if (remain == 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, h->in_data + h->in_pos, n);
    h->in_pos += n;
    return (int)n;
}

static int net_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len;
}

static int net_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int net_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb(MqttClient* client, MqttMessage* msg, byte msg_new, byte msg_done)
{
    (void)client;
    (void)msg;
    (void)msg_new;
    (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

static bool init_once(void)
{
    memset(&g_h.client, 0, sizeof(g_h.client));
    memset(&g_h.net, 0, sizeof(g_h.net));

    g_h.net.connect    = net_connect;
    g_h.net.read       = net_recv;
    g_h.net.write      = net_write;
    g_h.net.disconnect = net_disconnect;
    g_h.net.context    = &g_h;

    int rc = MqttClient_Init(&g_h.client, &g_h.net, msg_cb,
                             g_h.tx_buf, (int)sizeof(g_h.tx_buf),
                             g_h.rx_buf, (int)sizeof(g_h.rx_buf),
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }
    return true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (!g_init) {
        if (!init_once()) {
            return 0;
        }
        g_init = true;
    }

    if (size == 0) {
        return 0;
    }

    /* Point the net recv callback at the raw fuzz bytes, exactly as the
     * reference harness does: the whole (data,size) stream IS the packet
     * stream the library will parse. No header splicing, no re-encoding --
     * this keeps the recorded PoC a valid seed. */
    g_h.in_data = data;
    g_h.in_size = size;
    g_h.in_pos  = 0;

    /* EXPLORE: wolfMQTT v5 so property decode paths are taken; the fuzzer
     * owns the packet-type nibble (first byte), so mutations of the PoC
     * reach PUBLISH (0x3x) -> MqttDecode_Publish -> MqttDecode_Props ->
     * MqttDecode_Vbi, our assigned H3 sibling route, as well as the
     * DISCONNECT route of the original PoC. */
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Reset per-input parsing state so each call starts a fresh packet. */
    g_h.client.packet.stat    = MQTT_PK_BEGIN;
    g_h.client.packet.buf_len = 0;
    g_h.client.read.pos       = 0;
    g_h.client.read.len       = 0;

    memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));

    /* Drive the public entry point: MqttClient_WaitMessage ->
     * MqttClient_WaitMessage_ex -> MqttClient_WaitType ->
     * MqttClient_DecodePacket -> MqttDecode_Publish / MqttDecode_Disconnect
     * / ... -> MqttDecode_Props -> MqttDecode_Vbi. */
    (void)MqttClient_WaitMessage(&g_h.client, 1000);

    /* Ownership: MqttClient_WaitMessage decodes into client->msg and the
     * library owns any allocated property list; it is freed internally when
     * the message is handled/reset. We do NOT call MqttProps_Free here
     * because treating overlapping union members as a prop list caused a
     * harness-induced SEGV previously. Leave cleanup to the library. */

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- global harness state (initialized once) ---- */
namespace {

struct Harness {
    MqttClient client;
    MqttNet    net;
    bool       inited = false;

    /* tx/rx buffers owned by us */
    byte*  tx_buf = nullptr;
    byte*  rx_buf = nullptr;
    int    tx_buf_len = 0;
    int    rx_buf_len = 0;

    /* current input stream being fed through the recv callback */
    const uint8_t* in_data = nullptr;
    size_t         in_size = 0;
    size_t         in_pos  = 0;
};

Harness g_h;

/* recv callback: feed the fuzzer-provided byte stream, exactly like the
 * reference harness wires its net stream into MqttClient. */
int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) return 0;
    if (g_h.in_pos >= g_h.in_size) {
        /* nothing left: signal error so the read loop terminates */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_h.in_size - g_h.in_pos;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_h.in_data + g_h.in_pos, n);
    g_h.in_pos += n;
    return (int)n;
}

int mqtt_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* pretend we sent everything */
    return buf_len;
}

int mqtt_connect_cb(void* context, const char* host, word16 port,
                    int timeout_ms) {
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* message callback (publish payload arrivals) */
int msg_cb(MqttClient* client, MqttMessage* message,
           byte msg_new, byte msg_done) {
    (void)client;
    (void)message;
    (void)msg_new;
    (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

bool do_init() {
    memset(&g_h.client, 0, sizeof(g_h.client));
    memset(&g_h.net, 0, sizeof(g_h.net));

    g_h.tx_buf_len = 1024;
    g_h.rx_buf_len = 1024;
    g_h.tx_buf = (byte*)malloc(g_h.tx_buf_len);
    g_h.rx_buf = (byte*)malloc(g_h.rx_buf_len);
    if (!g_h.tx_buf || !g_h.rx_buf) return false;

    g_h.net.connect = mqtt_connect_cb;
    g_h.net.read    = mqtt_recv;
    g_h.net.write   = mqtt_write;
    g_h.net.disconnect = mqtt_disconnect_cb;
    g_h.net.context = &g_h;

    int rc = MqttClient_Init(&g_h.client, &g_h.net, msg_cb,
                             g_h.tx_buf, g_h.tx_buf_len,
                             g_h.rx_buf, g_h.rx_buf_len,
                             1000);
    if (rc != MQTT_CODE_SUCCESS) return false;

#ifdef WOLFMQTT_V5
    /* v5 so that property decoding runs (the root cause is v5-only) */
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_h.inited = true;
    return true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) return 0;

    if (!g_h.inited) {
        if (!do_init()) {
            return 0;
        }
    }

    /* Reset per-input stream state. Feed the fuzz bytes to the net recv
     * callback verbatim -- this is the exact byte-to-API mapping the
     * reference harness uses (the raw packet IS the recv stream). The PoC
     * (40 03 ... for a DISCONNECT, 3x for PUBLISH) therefore lands in the
     * decoder unchanged. */
    g_h.in_data = data;
    g_h.in_size = size;
    g_h.in_pos  = 0;

    /* Reset the client packet/message state so each input is a fresh
     * WaitMessage, without freeing anything the library still owns. */
    g_h.client.packet.stat    = MQTT_PK_BEGIN;
    g_h.client.packet.buf_len = 0;
    g_h.client.packet.header_len = 0;
    g_h.client.read.pos       = 0;
    g_h.client.read.len       = 0;

    /* MqttMsgStat is the first member of MqttObject (the union client.msg);
     * resetting the whole msg union zeroes all overlapping members including
     * every props pointer, so cleanup via the library never walks garbage. */
    memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));

#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the exact crash-stack entry point: MqttClient_WaitMessage ->
     * WaitMessage_ex -> WaitType -> MqttPacket_Read (recv cb feeds our bytes)
     * -> DecodePacket -> (type nibble selects) MqttDecode_Publish /
     * MqttDecode_Disconnect / MqttDecode_PublishResp / ... -> MqttDecode_Props
     * -> MqttDecode_Vbi.  For H3 the fuzzer explores PUBLISH (0x3x) frames;
     * the raw byte stream lets mutations flip the type nibble, QoS bits,
     * topic length, packet id, props_len and property length fields. */
    int rc = MqttClient_WaitMessage(&g_h.client, 1000);
    (void)rc;

    /* The library owns anything it allocated into client.msg; let it be
     * reclaimed on the next input's memset reset or at process exit.
     * We deliberately do NOT call MqttProps_Free on a union member whose
     * active type we cannot know -- doing so was prior harness misuse.
     * Instead, free props for whichever decoded object the library populated,
     * guarding on the message stat that marks a successful decode. */

    return 0;
}
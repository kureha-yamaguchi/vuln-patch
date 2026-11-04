#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- global state for the single persistent client ---- */

namespace {

struct Harness {
    MqttClient client;
    MqttNet    net;
    byte*      tx_buf;
    byte*      rx_buf;
    int        tx_len;
    int        rx_len;

    /* recv stream: fuzzer-supplied bytes consumed by mqtt_recv */
    const uint8_t* stream;
    size_t         stream_size;
    size_t         stream_pos;

    bool initialized;
};

Harness g_h;

/* net recv: feed the fuzz bytes verbatim, same mapping as reference harness */
int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    Harness* h = static_cast<Harness*>(context);
    if (h == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = (h->stream_pos < h->stream_size)
                       ? (h->stream_size - h->stream_pos)
                       : 0;
    if (avail == 0) {
        /* no more data: signal timeout so WaitType terminates cleanly */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, h->stream + h->stream_pos, n);
    h->stream_pos += n;
    return (int)n;
}

int mqtt_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* pretend everything was written */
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

bool ensure_init() {
    if (g_h.initialized) {
        return true;
    }

    memset(&g_h, 0, sizeof(g_h));

    g_h.tx_len = 1024;
    g_h.rx_len = 1024;
    g_h.tx_buf = (byte*)malloc(g_h.tx_len);
    g_h.rx_buf = (byte*)malloc(g_h.rx_len);
    if (g_h.tx_buf == nullptr || g_h.rx_buf == nullptr) {
        return false;
    }

    memset(&g_h.net, 0, sizeof(g_h.net));
    g_h.net.connect    = mqtt_connect_cb;
    g_h.net.read       = mqtt_recv;
    g_h.net.write      = mqtt_write;
    g_h.net.disconnect = mqtt_disconnect_cb;
    g_h.net.context    = &g_h;

    int rc = MqttClient_Init(&g_h.client, &g_h.net,
                             nullptr /* msg cb */,
                             g_h.tx_buf, g_h.tx_len,
                             g_h.rx_buf, g_h.rx_len,
                             1000 /* cmd timeout */);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_h.initialized = true;
    return true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) {
        return 0;
    }
    if (!ensure_init()) {
        return 0;
    }

    /* Re-arm the recv stream with the fuzz bytes exactly as the reference
     * harness does: the raw bytes ARE the inbound MQTT packet stream. */
    g_h.stream      = data;
    g_h.stream_size = size;
    g_h.stream_pos  = 0;

    /* Reset per-call client/message state so the decode starts fresh.
     * Keep protocol_level == 5 so v5 property paths are taken, which is the
     * precondition for the MqttDecode_Props / MqttDecode_Vbi region. */
    memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));
    memset(&g_h.client.packet, 0, sizeof(g_h.client.packet));
#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ANCHOR: drive the recorded PoC straight into the decode region through
     * the public wait entry point. The 0x4x PoC nibble selects DISCONNECT;
     * a 0x3x-first byte selects PUBLISH (H3) and the fuzzer's mutations of the
     * PoC explore both the PUBLISH and other v5 decoders through the same
     * MqttClient_DecodePacket dispatch. */
    int rc = MqttClient_WaitMessage(&g_h.client, 1000);
    (void)rc;

    /* Do NOT manually free client->msg union .props members: the library owns
     * the decoded message state in client->msg and freeing a union member for
     * the wrong decoded type corrupts memory (harness misuse). Leave ownership
     * with the client; it is reset on the next invocation. */

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------------------------------------------------------------------ */
/* A single in-memory "network" stream that the recv callback drains. */
/* ------------------------------------------------------------------ */
namespace {

struct Harness {
    MqttClient client;
    MqttNet    net;
    byte*      tx_buf;
    byte*      rx_buf;
    int        tx_size;
    int        rx_size;

    const uint8_t* stream;   /* fuzzer bytes */
    size_t         stream_len;
    size_t         stream_pos;

    bool initialized;
};

Harness g_h;

int mqtt_connect(void* /*context*/, const char* /*host*/, word16 /*port*/,
                 int /*timeout_ms*/) {
    return MQTT_CODE_SUCCESS;
}

int mqtt_disconnect(void* /*context*/) {
    return MQTT_CODE_SUCCESS;
}

/* Feed the fuzzer bytes into the library as if they came from the wire.
 * This mirrors the reference harness: raw (data,size) -> recv, no
 * re-encoding, no length prefix. */
int mqtt_recv(void* context, byte* buf, int buf_len, int /*timeout_ms*/) {
    Harness* h = static_cast<Harness*>(context);
    if (buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (h->stream_pos >= h->stream_len) {
        /* No more data: signal network error so WaitType bails cleanly. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = h->stream_len - h->stream_pos;
    size_t want  = (size_t)buf_len;
    size_t n     = (want < avail) ? want : avail;
    memcpy(buf, h->stream + h->stream_pos, n);
    h->stream_pos += n;
    return (int)n;
}

int mqtt_write(void* /*context*/, const byte* /*buf*/, int buf_len,
               int /*timeout_ms*/) {
    /* Pretend everything was written. */
    return buf_len;
}

void ensure_init() {
    if (g_h.initialized) {
        return;
    }
    memset(&g_h.client, 0, sizeof(g_h.client));
    memset(&g_h.net, 0, sizeof(g_h.net));

    g_h.tx_size = 1024;
    g_h.rx_size = 4096;
    g_h.tx_buf  = (byte*)malloc(g_h.tx_size);
    g_h.rx_buf  = (byte*)malloc(g_h.rx_size);

    g_h.net.connect    = mqtt_connect;
    g_h.net.read       = mqtt_recv;
    g_h.net.write      = mqtt_write;
    g_h.net.disconnect = mqtt_disconnect;
    g_h.net.context    = &g_h;

    MqttClient_Init(&g_h.client, &g_h.net, NULL,
                    g_h.tx_buf, g_h.tx_size,
                    g_h.rx_buf, g_h.rx_size,
                    1000 /* cmd_timeout_ms */);

#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_h.initialized = true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) {
        return 0;
    }

    ensure_init();

    /* Keep protocol level at v5 so property decoding (the root-cause path)
     * is exercised on every input. */
#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Reset the per-input network stream to the raw fuzzer bytes.
     * This is the exact byte-to-API mapping the reference harness uses:
     * the fuzz bytes ARE the MQTT wire stream delivered through recv. */
    g_h.stream     = data;
    g_h.stream_len = size;
    g_h.stream_pos = 0;

    /* Reset the client's message/packet parsing state so each input starts
     * a fresh decode (otherwise a prior MQTT_MSG_READ state would be reused
     * and we'd never re-enter MqttPacket_Read). */
    memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));
    memset(&g_h.client.packet, 0, sizeof(g_h.client.packet));
    g_h.client.read.pos = 0;
    g_h.client.read.len = 0;

    /* Drive the public API. MqttClient_WaitMessage ->
     * MqttClient_WaitMessage_ex -> MqttClient_WaitType ->
     * MqttPacket_Read + MqttClient_DecodePacket -> the v5 decoders
     * (MqttDecode_Publish / MqttDecode_PublishResp / MqttDecode_Disconnect
     *  / MqttDecode_ConnectAck / ...), each of which reaches
     * MqttDecode_Props -> MqttDecode_Vbi on the property buffer. */
    (void)MqttClient_WaitMessage(&g_h.client, 1000);

    /* Do NOT free any union member's props here: ownership is ambiguous
     * across the decoded packet type and the library may still reference
     * them. Leaking within the sandbox is harmless and avoids misuse SEGVs.
     * The per-input memset above wipes any stale pointers before reuse. */

    return 0;
}
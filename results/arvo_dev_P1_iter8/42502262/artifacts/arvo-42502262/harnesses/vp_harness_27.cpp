#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Recv-stream state: the fuzz input is delivered verbatim as the network
 * byte stream, exactly as the reference harness's recv() drains bytes from
 * its Datasource and hands them to MqttPacket_Read -> MqttSocket_Read. No
 * prefix is consumed, no re-encoding: the PoC bytes reach DecodePacket as-is. */
namespace {

struct RecvStream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

RecvStream g_stream;

int my_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int my_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_stream.pos < g_stream.size) ? (g_stream.size - g_stream.pos) : 0;
    if (avail == 0) {
        /* No more bytes: signal an error so the read loop terminates instead
         * of spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_stream.data + g_stream.pos, n);
    g_stream.pos += n;
    return (int)n;
}

int my_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend all bytes were sent so encode/send paths succeed. */
    return buf_len;
}

int my_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    /* Set up recv stream = the raw fuzz input, verbatim. This is the anchor:
     * the PoC bytes become the recv stream that drives DecodePacket. */
    g_stream.data = data;
    g_stream.size = size;
    g_stream.pos  = 0;

    /* Allocate client structures. We keep buffers small-ish but larger than
     * the minimum header so that the length-trust overflow (writing past a
     * caller buffer / rx_buf) can manifest. The reference harness lets the
     * fuzzer own buffer sizes; we fix a modest rx/tx buffer so DecodePacket
     * trusts wire lengths against client->packet.buf_len. */
    const int rx_buf_len = 1024;
    const int tx_buf_len = 1024;

    MqttClient* client = (MqttClient*)calloc(1, sizeof(MqttClient));
    MqttNet* net = (MqttNet*)calloc(1, sizeof(MqttNet));
    byte* rx_buf = (byte*)malloc(rx_buf_len);
    byte* tx_buf = (byte*)malloc(tx_buf_len);

    if (client == nullptr || net == nullptr || rx_buf == nullptr || tx_buf == nullptr) {
        free(client); free(net); free(rx_buf); free(tx_buf);
        return 0;
    }

    net->connect    = my_connect;
    net->read       = my_recv;
    net->write      = my_write;
    net->disconnect = my_disconnect;
    net->context    = client;

    int rc;
    try {
        rc = MqttClient_Init(client, net, nullptr /* msg cb */,
                             tx_buf, tx_buf_len,
                             rx_buf, rx_buf_len,
                             1000 /* cmd_timeout_ms */);
    } catch (...) {
        free(client); free(net); free(rx_buf); free(tx_buf);
        return 0;
    }
    if (rc != MQTT_CODE_SUCCESS) {
        free(client); free(net); free(rx_buf); free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Exercise the V5 decode branches (props, reason codes) where the same
     * length-trust assumption also lives. */
    client->protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#else
    client->protocol_level = 4;
#endif

    /* NEW ROUTE: reach MqttClient_WaitType -> MqttClient_HandlePacket ->
     * MqttClient_DecodePacket through the public entry MqttClient_WaitMessage_ex,
     * which no accepted harness used as the driver for this packet. The incoming
     * packet type is selected entirely by the first wire byte (the fuzzer owns
     * the type nibble and every declared length field), so whatever branch the
     * input selects (PUBLISH / *_ACK / AUTH / etc.) runs its decode on the raw
     * stream. */
    MqttObject* msg = (MqttObject*)calloc(1, sizeof(MqttObject));
    if (msg == nullptr) {
        free(client); free(net); free(rx_buf); free(tx_buf);
        return 0;
    }

    try {
        /* Drive the full stream: WaitMessage_ex loops, reading packets from the
         * recv stream and decoding each. This exercises DecodePacket on the raw
         * fuzz bytes repeatedly as the stream is consumed. */
        for (int iter = 0; iter < 8; iter++) {
            memset(msg, 0, sizeof(MqttObject));
            rc = MqttClient_WaitMessage_ex(client, msg, 1000);
            if (rc == MQTT_CODE_CONTINUE) {
                continue;
            }
            /* Any negative rc (network end-of-stream, decode error) means we
             * are done with this input. Do NOT free union members here: the
             * MqttObject is a union, so props pointers of inactive members
             * alias unrelated bytes. Ownership of any decoded props stays with
             * the library's own cleanup paths. */
            if (rc <= 0) {
                break;
            }
        }
    } catch (...) {
        free(msg);
        free(client); free(net); free(rx_buf); free(tx_buf);
        return 0;
    }

    /* Teardown. Do not call MqttClient_PropsFree on union members (that was the
     * harness-fault SEGV). Just release the memory the harness itself owns. */
    free(msg);
    free(client);
    free(net);
    free(rx_buf);
    free(tx_buf);
    return 0;
}
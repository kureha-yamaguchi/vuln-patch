#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Per-input network stream state: the fuzz bytes ARE the raw packet stream,
 * served to the library through the recv callback exactly as the reference
 * harness does (no container, no prefix, no re-encoding). */
struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_state.pos < g_state.size) ? (g_state.size - g_state.pos)
                                                : 0;
    if (avail == 0) {
        /* No more data: signal an error so the read loop terminates rather
         * than spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend all bytes were written. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* RX/TX buffers sized exactly like a typical build so that
 * MqttPacket_Read reads into a heap buffer that can be overrun by the
 * unchecked VBI/property-length logic. */
#define FUZZ_RX_BUF_SIZE 1024
#define FUZZ_TX_BUF_SIZE 1024

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2) return 0;

    /* Set up the network stream state (the fuzz bytes are the raw packet). */
    g_state.data = data;
    g_state.size = size;
    g_state.pos  = 0;

    /* Heap-allocate the client and buffers per-call: the overflow is a READ
     * past the end of the rx buffer, which ASAN catches on a heap allocation
     * of the right size. */
    MqttClient* client = (MqttClient*)calloc(1, sizeof(MqttClient));
    MqttNet* net = (MqttNet*)calloc(1, sizeof(MqttNet));
    byte* rx_buf = (byte*)malloc(FUZZ_RX_BUF_SIZE);
    byte* tx_buf = (byte*)malloc(FUZZ_TX_BUF_SIZE);
    if (client == NULL || net == NULL || rx_buf == NULL || tx_buf == NULL) {
        free(client); free(net); free(rx_buf); free(tx_buf);
        return 0;
    }

    net->connect    = mqtt_connect_cb;
    net->read       = mqtt_recv_cb;
    net->write      = mqtt_write_cb;
    net->disconnect = mqtt_disconnect_cb;
    net->context    = NULL;

    if (MqttClient_Init(client, net, NULL, tx_buf, FUZZ_TX_BUF_SIZE,
                        rx_buf, FUZZ_RX_BUF_SIZE, 1000) != MQTT_CODE_SUCCESS) {
        free(client); free(net); free(rx_buf); free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Properties are only decoded for protocol level 5 — this is the dialect
     * that reaches MqttDecode_Props from every decode path (Publish included).
     */
    client->protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Ensure the message state machine starts fresh so WaitType performs a
     * full read + decode cycle on our stream. The msg union's leading
     * MqttMsgStat is cleared by calloc above. */

    /* Primary route (H3): drive the raw fuzz-byte stream through the public
     * WaitMessage entry point. The library reads the packet via the net recv
     * callback, dispatches on the type nibble, and for a 0x3x PUBLISH v5 frame
     * reaches MqttDecode_Publish -> MqttDecode_Props -> MqttDecode_Vbi with
     * the unchecked prop_len/property-length logic. For the recorded PoC
     * (type 0x40 == PUBREC) it reaches MqttDecode_PublishResp and the same
     * Props/Vbi region. We do NOT re-encode: whatever packet type the fuzzer
     * supplies selects which decoder runs. */
    (void)MqttClient_WaitMessage(client, 1000);

    /* Do NOT free client->msg.*.props: those pointers are owned by the library
     * and may alias non-pointer union data for packet types we didn't decode.
     * Freeing them is harness misuse. We simply drop the whole client. */

    free(client);
    free(net);
    free(rx_buf);
    free(tx_buf);
    return 0;
}
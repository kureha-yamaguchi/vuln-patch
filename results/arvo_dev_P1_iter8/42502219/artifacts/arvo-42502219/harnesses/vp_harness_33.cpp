#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Per-input feed state for the recv callback */
static const uint8_t* g_data = nullptr;
static size_t g_size = 0;
static size_t g_pos = 0;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remaining = (g_pos < g_size) ? (g_size - g_pos) : 0;
    if (remaining == 0) {
        /* No more data: signal error so the client stops waiting */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remaining) n = remaining;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb(MqttClient* client, MqttMessage* message, byte msg_new,
                  byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    /* Buffers sized like fuzzer.cpp's Initialize (one allocation per input).
     * rx_buf must be large enough for MqttPacket_Read to copy into. */
    static const int kBufLen = 1024;
    byte* rx_buf = (byte*)malloc(kBufLen);
    byte* tx_buf = (byte*)malloc(kBufLen);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, kBufLen);
    memset(tx_buf, 0, kBufLen);

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = nullptr;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    /* Feed state for recv callback */
    g_data = data;
    g_size = size;
    g_pos = 0;

    int rc = MqttClient_Init(&client, &net, msg_cb,
                             tx_buf, kBufLen, rx_buf, kBufLen,
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property-decoding paths are taken (CONNACK/DISCONNECT etc.) */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the wait loop: MqttClient_WaitMessage ->
     *   MqttClient_WaitMessage_ex -> MqttClient_WaitType ->
     *   MqttPacket_Read (pulls bytes via fuzz_recv) ->
     *   MqttClient_DecodePacket -> dispatch on the packet-type byte.
     *
     * The anchor PoC's first byte 0x40 selects DISCONNECT -> MqttDecode_Disconnect
     * -> MqttDecode_Props -> MqttDecode_Vbi (the recorded overread).
     *
     * A mutated first byte 0x20 selects CONNECT_ACK -> MqttDecode_ConnectAck
     * -> MqttDecode_Props -> MqttDecode_Vbi (the assigned H2 sibling path).
     *
     * We feed the raw fuzz bytes unchanged, exactly as the reference harness'
     * recv callback does, so the PoC byte->API mapping is preserved. */

    /* The MqttObject union top is a MqttMsgStat; MQTT_MSG_BEGIN == 0.
     * memset above already zeroed it, so state starts at MQTT_MSG_BEGIN. */
    (void)MqttClient_WaitMessage(&client, 1000);

    /* Do NOT call teardown/prop-free paths: freeing the decoded property list
     * trips an unrelated MqttProps_Free SEGV that is not this root cause.
     * The decoded objects live inside the stack 'client.msg' union and own no
     * heap we must release here. Just drop our own buffers. */
    free(rx_buf);
    free(tx_buf);
    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FuzzState g_state;

/* recv callback: hand the fuzzed bytes to MqttPacket_Read in chunks */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t remain = (g_state.off < g_state.size) ? (g_state.size - g_state.off) : 0;
    if (remain == 0) {
        /* no more data: signal network error so the client stops waiting */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;
    memcpy(buf, g_state.data + g_state.off, n);
    g_state.off += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len;
}

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static void msg_cb(MqttClient* client, MqttMessage* msg, byte new_cb,
                   byte done) {
    (void)client;
    (void)msg;
    (void)new_cb;
    (void)done;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    /* Buffers sized exactly like the reference harness: allocate rx/tx so an
       over-read in MqttDecode_Vbi runs off the end of the heap allocation. */
    const int kBufSize = (int)size + 16;

    byte* tx_buf = (byte*)malloc(kBufSize);
    byte* rx_buf = (byte*)malloc((size_t)size); /* tight bound = ASAN redzone */
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = nullptr;

    g_state.data = data;
    g_state.size = size;
    g_state.off = 0;

    int rc = MqttClient_Init(&client, &net, msg_cb, tx_buf, kBufSize, rx_buf,
                             (int)size, 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property-decoding path (MqttDecode_Props) is active. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the fuzzed bytes through the full WaitMessage decode chain:
       MqttClient_WaitMessage -> WaitMessage_ex -> WaitType ->
       MqttPacket_Read (fills rx_buf from fuzz_recv) ->
       MqttClient_DecodePacket -> MqttDecode_Disconnect/etc ->
       MqttDecode_Props -> MqttDecode_Vbi. */
    int wrc = MqttClient_WaitMessage(&client, 1000);

    /* Oracle: MqttClient_WaitMessage must never return a positive length that
       exceeds the number of bytes we actually supplied through the network
       callback. A correct decoder consumes <= bytes_fed. A positive return
       larger than what was read implies the decoder walked past its buffer
       (the same root cause as the reported over-read) without a sanitizer
       necessarily firing (e.g. if a future fix only clamped the symptom). */
    if (wrc > 0 && (size_t)wrc > g_state.off) {
        fprintf(stderr,
                "[oracle:wait-overconsume] WaitMessage returned %d but only "
                "%zu bytes were fed via recv\n",
                wrc, g_state.off);
        std::abort();
    }

    /* Explore a sibling entry path with the same parsed bytes: re-run the
       wait loop after resetting the stream, exercising repeated/re-entrant
       decode of the same input through a fresh message state. */
    g_state.off = 0;
    memset(&client.msg, 0, sizeof(client.msg));
    client.packet.stat = MQTT_PK_BEGIN;
    int wrc2 = MqttClient_WaitMessage(&client, 1000);

    if (wrc2 > 0 && (size_t)wrc2 > g_state.off) {
        fprintf(stderr,
                "[oracle:wait-overconsume-reentrant] WaitMessage returned %d "
                "but only %zu bytes were fed via recv\n",
                wrc2, g_state.off);
        std::abort();
    }

    MqttClient_DeInit(&client);

    free(tx_buf);
    free(rx_buf);
    return 0;
}
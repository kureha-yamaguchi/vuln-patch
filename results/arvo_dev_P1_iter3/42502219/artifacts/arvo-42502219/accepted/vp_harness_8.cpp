#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* State for feeding fuzz bytes into the client's recv path */
namespace {
    const uint8_t* g_data = nullptr;
    size_t g_size = 0;
    size_t g_off = 0;
}

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = (g_off < g_size) ? (g_size - g_off) : 0;
    if (remain == 0) {
        /* No more data: signal error so the read loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_data + g_off, n);
    g_off += n;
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

static int fuzz_msg_cb(MqttClient* client, MqttMessage* message,
                       byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    g_data = data;
    g_size = size;
    g_off = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &client;

    /* rx/tx buffers sized to hold the whole fuzz input. This is the
       allocation that gets overrun when a props length claims more bytes
       than were actually read into rx_buf. */
    int buf_len = (int)size;
    if (buf_len < 16) buf_len = 16;

    byte* tx_buf = (byte*)malloc(buf_len);
    byte* rx_buf = (byte*)malloc(buf_len);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, fuzz_msg_cb,
                             tx_buf, buf_len, rx_buf, buf_len, 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ANCHOR: drive the raw fuzz bytes through the wire-decode path exactly
       as the reference harness does (rx_buf is filled from fuzz_recv, then
       WaitMessage decodes based on the packet type byte rx_buf[0]).
       The recorded PoC (0x40 = DISCONNECT) reaches MqttDecode_Disconnect ->
       MqttDecode_Props -> MqttDecode_Vbi; libFuzzer mutating rx_buf[0] to
       0xF0 (AUTH) steers into MqttDecode_Auth -> MqttDecode_Props ->
       MqttDecode_Vbi, the assigned H2 sibling site, through the SAME
       props_len/buf_len arithmetic. */
    (void)MqttClient_WaitMessage(&client, 1000);

    /* EXPLORE: reset the feed offset and wait again so a second, differently
       sized decode of the remaining bytes exercises re-entrant use of the
       same props arithmetic. */
    g_off = 0;
    (void)MqttClient_WaitMessage(&client, 1000);

    MqttClient_DeInit(&client);
    free(tx_buf);
    free(rx_buf);
    return 0;
}
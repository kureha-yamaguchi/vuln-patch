#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Per-input feed state for the recv callback */
namespace {
    const uint8_t* g_data = nullptr;
    size_t g_size = 0;
    size_t g_pos = 0;
}

/* recv: hand the library the raw fuzz bytes, exactly like the reference
 * harness does (it reads out of a buffer it was initialized with and
 * returns however many bytes the library asks for). */
static int fuzz_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = (g_pos < g_size) ? (g_size - g_pos) : 0;
    if (remain == 0) {
        /* no more data: signal error so the read loop terminates */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return (int)n;
}

static int fuzz_write(void *context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len;
}

static int fuzz_connect(void *context, const char* host, word16 port, int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    /* Build the exploration container: force the fixed-header packet type
     * to CONNACK (0x20) so MqttClient_DecodePacket routes to
     * MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi (H2).
     *
     * We keep the rest of the bytes verbatim so the PoC's remaining-length,
     * props_len VBI and property bytes still reach the decoder unchanged.
     * The fuzzer owns every byte after the type nibble, including the
     * property length and property identifiers that control the overflow.
     */
    uint8_t* packet = (uint8_t*)malloc(size);
    if (packet == nullptr) {
        return 0;
    }
    memcpy(packet, data, size);

    /* CONNACK = type 2 (high nibble). Preserve the low-nibble flag bits
     * from the fuzz byte so mutations can still explore flag combinations. */
    packet[0] = (uint8_t)((MQTT_PACKET_TYPE_CONNECT_ACK << 4) | (packet[0] & 0x0F));

    g_data = packet;
    g_size = size;
    g_pos = 0;

    static const int RXTX = 4096;
    uint8_t* rx_buf = (uint8_t*)malloc(RXTX);
    uint8_t* tx_buf = (uint8_t*)malloc(RXTX);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(packet);
        free(rx_buf);
        free(tx_buf);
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
    net.context = &client;

    try {
        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx_buf, RXTX, rx_buf, RXTX, 1000);
        if (rc != MQTT_CODE_SUCCESS) {
            free(packet);
            free(rx_buf);
            free(tx_buf);
            return 0;
        }

#ifdef WOLFMQTT_V5
        /* Select MQTT v5 so the property-block decode path is taken. */
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        /* Drive the decode: this takes the same WaitType -> DecodePacket
         * path the reference harness drives through MqttClient_WaitMessage,
         * steered to the ConnectAck decoder. */
        (void)MqttClient_WaitMessage(&client, 1000);
    } catch (...) {
        free(packet);
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    free(packet);
    free(rx_buf);
    free(tx_buf);
    return 0;
}
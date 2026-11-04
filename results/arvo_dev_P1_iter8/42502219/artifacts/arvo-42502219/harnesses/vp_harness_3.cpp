#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Fuzzer-controlled receive buffer: feeds client->rx_buf via MqttPacket_Read */
namespace {

const uint8_t* g_data = nullptr;
size_t g_size = 0;
size_t g_off = 0;

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remain = g_size - g_off;
    if (remain == 0)
        return MQTT_CODE_ERROR_NETWORK;
    size_t n = (size_t)buf_len;
    if (n > remain)
        n = remain;
    memcpy(buf, g_data + g_off, n);
    g_off += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Static one-time library/client state */
struct FuzzState {
    MqttClient client;
    MqttNet net;
    std::vector<byte> tx_buf;
    std::vector<byte> rx_buf;
    bool ok = false;

    FuzzState() {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        tx_buf.resize(1024);
        rx_buf.resize(1024);

        net.connect = fuzz_connect;
        net.read = fuzz_recv;
        net.write = fuzz_write;
        net.disconnect = fuzz_disconnect;
        net.context = nullptr;

        int rc = MqttClient_Init(&client, &net, nullptr,
                                 tx_buf.data(), (int)tx_buf.size(),
                                 rx_buf.data(), (int)rx_buf.size(),
                                 1000);
        if (rc == MQTT_CODE_SUCCESS)
            ok = true;
    }
};

FuzzState* GetState() {
    static FuzzState* s = new FuzzState();
    return s;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4)
        return 0;

    FuzzState* st = GetState();
    if (!st->ok)
        return 0;

    MqttClient& client = st->client;

    /* Build a v5 CONNACK container in the harness, then splice fuzz bytes
     * into the property section so the fuzzer owns props_len and property
     * identifiers / data lengths. The first byte of the fixed header is
     * forced to 0x20 (CONNECT_ACK) so MqttClient_DecodePacket dispatches to
     * MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi. */

    std::vector<uint8_t> packet;
    packet.reserve(size + 8);

    /* fixed header type/flags: CONNACK */
    packet.push_back(0x20);

    /* The remaining-length field: let the fuzzer own it via the first
     * payload byte so VBI continuation / size mismatches are explored. */
    uint8_t remain_len = data[0];
    packet.push_back(remain_len);

    /* CONNACK acknowledge flags byte + reason code byte: fuzzer-owned */
    packet.push_back(data[1]); /* ack flags */
    packet.push_back(data[2]); /* reason code */

    /* remainder of fuzz input becomes the property section
     * (props_len VBI + property bytes), entirely fuzzer-controlled */
    for (size_t i = 3; i < size; i++)
        packet.push_back(data[i]);

    /* Set up the per-input recv source */
    g_data = packet.data();
    g_size = packet.size();
    g_off = 0;

    /* Reset client decode state so each input starts fresh. The MqttClient
     * stores decode progress in client.msg and client.packet; zero the ones
     * we can safely reach to force a clean read each call. */
    memset(&client.msg, 0, sizeof(client.msg));
    client.packet.stat = MQTT_PK_BEGIN;
    client.packet.buf_len = 0;
    client.read.pos = 0;
    client.read.len = 0;

    /* Protocol level v5 so the property path is taken */
#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    try {
        (void)MqttClient_WaitMessage(&client, 1000);
    } catch (...) {
        return 0;
    }

    return 0;
}
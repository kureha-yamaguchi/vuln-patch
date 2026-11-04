#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

#ifndef WOLFMQTT_MAX_RX
#define FUZZ_RX_BUF 4096
#define FUZZ_TX_BUF 4096
#endif

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_fuzz;

/* recv callback: stream fuzz bytes into the client's rx buffer, exactly
 * like the reference harness does (raw bytes, no re-encoding). */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;

    if (buf_len <= 0) {
        return 0;
    }

    size_t remain = (g_fuzz.pos < g_fuzz.size) ? (g_fuzz.size - g_fuzz.pos) : 0;
    if (remain == 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remain) {
        n = remain;
    }
    memcpy(buf, g_fuzz.data + g_fuzz.pos, n);
    g_fuzz.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len;
}

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_msg_cb(MqttClient* client, MqttMessage* message,
                       byte msg_new, byte msg_done)
{
    (void)client;
    (void)message;
    (void)msg_new;
    (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

struct ClientHolder {
    MqttClient client;
    MqttNet net;
    byte tx_buf[FUZZ_TX_BUF];
    byte rx_buf[FUZZ_RX_BUF];
    bool ok;

    ClientHolder() : ok(false) {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        net.connect = fuzz_connect;
        net.read    = fuzz_recv;
        net.write   = fuzz_write;
        net.disconnect = fuzz_disconnect;
        net.context = nullptr;

        int rc = MqttClient_Init(&client, &net, fuzz_msg_cb,
                                 tx_buf, FUZZ_TX_BUF,
                                 rx_buf, FUZZ_RX_BUF,
                                 1000);
        if (rc == MQTT_CODE_SUCCESS) {
            ok = true;
        }
    }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0) {
        return 0;
    }

    ClientHolder holder;
    if (!holder.ok) {
        return 0;
    }

    MqttClient* client = &holder.client;

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property-decode paths (MqttDecode_Props ->
     * MqttDecode_Vbi) are reachable: CONNACK / PUBLISH / etc. all gate
     * their property parsing on protocol_level == MQTT_CONNECT_PROTOCOL_LEVEL_5. */
    client->protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Feed the raw fuzz bytes to the recv callback, exactly as the
     * reference harness does (no length prefix, no re-encoding). */
    g_fuzz.data = data;
    g_fuzz.size = size;
    g_fuzz.pos  = 0;

    /* Reset the per-message state machine so WaitMessage begins fresh. */
    memset(&client->msg, 0, sizeof(client->msg));
    client->packet.stat = (MqttPacketStat)0;
    client->packet.buf_len = 0;
    client->packet.header_len = 0;
    client->read.pos = 0;
    client->read.len = 0;

    /* Drive the decode. MqttClient_WaitMessage -> WaitMessage_ex ->
     * WaitType -> DecodePacket dispatches to the per-packet-type decoder
     * (ConnectAck / Publish / Disconnect / ...) based on the first byte
     * of the fuzz input, reaching MqttDecode_Props -> MqttDecode_Vbi. */
    try {
        for (int i = 0; i < 8; i++) {
            int rc = MqttClient_WaitMessage(client, 1000);
            if (rc != MQTT_CODE_SUCCESS) {
                break;
            }
            /* Reset message state for a possible next packet. */
            memset(&client->msg, 0, sizeof(client->msg));
            client->packet.stat = (MqttPacketStat)0;
            client->packet.buf_len = 0;
        }
    } catch (...) {
        return 0;
    }

    return 0;
}
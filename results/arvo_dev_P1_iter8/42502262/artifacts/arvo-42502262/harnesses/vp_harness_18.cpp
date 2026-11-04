#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* ---- recv/write context: stream the fuzz bytes into the library ---- */
struct FuzzStream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzStream* s = static_cast<FuzzStream*>(context);
    if (buf_len <= 0) return 0;
    size_t avail = (s->pos < s->size) ? (s->size - s->pos) : 0;
    if (avail == 0) {
        /* No more data: signal error so the client stops looping. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, s->data + s->pos, n);
    s->pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

#define TXRX_BUF_SZ 1024

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4) return 0;

    /* Context that streams (data,size) to the client's recv callback. */
    FuzzStream stream;
    stream.data = data;
    stream.size = size;
    stream.pos  = 0;

    MqttClient client;
    MqttNet net;
    byte tx_buf[TXRX_BUF_SZ];
    byte rx_buf[TXRX_BUF_SZ];

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));
    memset(tx_buf, 0, sizeof(tx_buf));
    memset(rx_buf, 0, sizeof(rx_buf));

    net.connect = mqtt_connect_cb;
    net.read    = mqtt_recv_cb;
    net.write   = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = &stream;

    try {
        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx_buf, sizeof(tx_buf),
                                 rx_buf, sizeof(rx_buf),
                                 1000 /* cmd_timeout_ms */);
        if (rc != MQTT_CODE_SUCCESS) {
            return 0;
        }

#ifdef WOLFMQTT_V5
        /* Select V5 so the AUTH decode path and property parsing is active. */
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

        /* Build the AUTH request object. The controlling wire fields
         * (reason code, property length) are owned by the fuzzer via the
         * recv stream; here we only carve a couple of request-side bytes
         * from the input so libFuzzer can vary request shape too. */
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));

        /* reason_code is a plain byte field in MqttAuth; let the fuzzer drive
         * it. Do not cast to a named enum (not available in this build). */
        auth.reason_code = (byte)data[0];

#ifdef WOLFMQTT_V5
        auth.props = NULL;
#endif

        /* H7 route: MqttClient_Auth -> MqttClient_WaitType waits for AUTH,
         * MqttPacket_Read pulls fuzz bytes via mqtt_recv_cb, and
         * MqttClient_DecodePacket dispatches the AUTH branch (MqttDecode_Auth)
         * on the fuzzed recv stream. */
        rc = MqttClient_Auth(&client, &auth);
        (void)rc;

        /* IMPORTANT: Do NOT free auth.props / call MqttProps_Free here.
         * MqttObject-style aliasing and library-owned memory make manual
         * cleanup of the union field a harness fault. The library owns and
         * frees any props it attached along the Auth path; releasing nothing
         * here keeps the harness defensive and avoids freeing wild pointers. */
    }
    catch (...) {
        return 0;
    }

    return 0;
}
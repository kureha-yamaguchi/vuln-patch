#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Feeder state: supplies bytes to the client's recv callback ---- */
namespace {

struct Feeder {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

Feeder g_feeder;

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
    size_t avail = (g_feeder.pos < g_feeder.size)
                       ? (g_feeder.size - g_feeder.pos) : 0;
    if (avail == 0) {
        /* No more bytes: signal error so reader does not spin forever. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feeder.data + g_feeder.pos, n);
    g_feeder.pos += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend we wrote everything. */
    return buf_len;
}

int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Global message callback for the client. */
int fuzz_msg_cb(MqttClient* client, MqttMessage* message,
                byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    /* Set up the feeder that backs the recv callback with the fuzz input. */
    g_feeder.data = data;
    g_feeder.size = size;
    g_feeder.pos  = 0;

    /* Buffers sized like the reference harness's Initialize(). The PoC is
       189 bytes; use a generous but fixed buffer. */
    const int kBufSize = 1024;
    std::vector<byte> tx_buf(kBufSize, 0);
    std::vector<byte> rx_buf(kBufSize, 0);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &client;

    int rc = MqttClient_Init(&client, &net, fuzz_msg_cb,
                             tx_buf.data(), kBufSize,
                             rx_buf.data(), kBufSize,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure V5 property decoding path is taken (the crash region). */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    MqttClient_SetPropertyCallback(&client, NULL, NULL);
#endif

    /* ---- EXPLORE BEFORE ANCHOR ----
       Drive several direct decoder entry points over the same fuzz bytes,
       so these functions get coverage even though the vulnerable build will
       crash at the anchored MqttClient_WaitMessage call below. All of these
       funnel into MqttDecode_Vbi / MqttDecode_Props for V5 inputs and give
       the fuzzer distinct routes into the touched region. */
    {
        int len = (int)(size < (size_t)kBufSize ? size : (size_t)kBufSize);
        std::vector<byte> buf(data, data + len);

        /* Disconnect (the original crash's packet type) as a direct call. */
        {
            MqttDisconnect disc;
            memset(&disc, 0, sizeof(disc));
            int r = MqttDecode_Disconnect(buf.data(), len, &disc);
            (void)r;
#ifdef WOLFMQTT_V5
            if (disc.props) {
                MqttProps_Free(disc.props);
            }
#endif
        }

        /* Auth path into Vbi/Props. */
        {
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            int r = MqttDecode_Auth(buf.data(), len, &auth);
            (void)r;
#ifdef WOLFMQTT_V5
            if (auth.props) {
                MqttProps_Free(auth.props);
            }
#endif
        }

        /* ConnectAck path into Vbi/Props. */
        {
            MqttConnectAck ack;
            memset(&ack, 0, sizeof(ack));
#ifdef WOLFMQTT_V5
            ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            int r = MqttDecode_ConnectAck(buf.data(), len, &ack);
            (void)r;
#ifdef WOLFMQTT_V5
            if (ack.props) {
                MqttProps_Free(ack.props);
            }
#endif
        }

        /* UnsubscribeAck path into Vbi/Props. */
        {
            MqttUnsubscribeAck uack;
            memset(&uack, 0, sizeof(uack));
            int r = MqttDecode_UnsubscribeAck(buf.data(), len, &uack);
            (void)r;
#ifdef WOLFMQTT_V5
            if (uack.props) {
                MqttProps_Free(uack.props);
            }
#endif
        }

        /* Publish path (reaches Props for V5). */
        {
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
#ifdef WOLFMQTT_V5
            pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            int r = MqttDecode_Publish(buf.data(), len, &pub);
            (void)r;
#ifdef WOLFMQTT_V5
            if (pub.props) {
                MqttProps_Free(pub.props);
            }
#endif
        }

        /* ---- ORACLE on MqttDecode_Vbi ----
           A correct variable-byte-integer decoder must never report that it
           consumed more bytes than it was given, and the number of continuation
           bytes it walked must stay within buf_len. The crash's root cause is
           Vbi reading past the buffer because its caller passes a length that
           does not actually bound the readable region. We mirror the public
           contract directly: feed Vbi exactly 'len' bytes and check it does not
           claim to have consumed more than len. */
        if (len > 0) {
            word32 value = 0;
            int consumed = MqttDecode_Vbi(buf.data(), &value, (word32)len);
            if (consumed > len) {
                fprintf(stderr,
                    "[oracle:vbi-overrun] MqttDecode_Vbi consumed %d bytes "
                    "from a %d-byte buffer\n", consumed, len);
                std::abort();
            }
        }
    }

    /* ---- ANCHOR ----
       Drive the real WaitMessage path. This feeds the fuzz bytes through the
       recv callback into MqttPacket_Read -> MqttClient_DecodePacket ->
       MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi, exactly the
       crash stack from the report. The PoC's first byte 0x40 selects the
       packet type consumed here. */
    rc = MqttClient_WaitMessage(&client, 1000);
    (void)rc;

    return 0;
}
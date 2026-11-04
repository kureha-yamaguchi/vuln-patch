#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* Global recv feed state */
static const uint8_t* g_data = nullptr;
static size_t g_size = 0;
static size_t g_pos = 0;

static byte g_tx_buf[1024];
static byte g_rx_buf[4096];

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    if (g_pos >= g_size) {
        /* no more data -> signal error so the wait loop terminates */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = g_size - g_pos;
    size_t n = (size_t)buf_len < remain ? (size_t)buf_len : remain;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb_dummy(MqttClient* client, MqttMessage* message,
                        byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    /* Set up the recv feed to serve the raw PoC bytes verbatim. */
    g_data = data;
    g_size = size;
    g_pos = 0;

    MqttClient client;
    MqttNet net;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = nullptr;

    try {
        int rc = MqttClient_Init(&client, &net, msg_cb_dummy,
                                 g_tx_buf, (int)sizeof(g_tx_buf),
                                 g_rx_buf, (int)sizeof(g_rx_buf),
                                 1000);
        if (rc != MQTT_CODE_SUCCESS)
            return 0;
    } catch (...) {
        return 0;
    }

    /* H2 exploration: drive the v5 property path so a CONNACK (type 0x20)
       or any v5 packet with properties reaches MqttDecode_Props ->
       MqttDecode_Vbi. The protocol_level drives whether property decode
       happens; set to v5 so the property section is parsed. */
#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Reset message/packet decode state to a clean BEGIN so WaitMessage
       starts a fresh read of our fuzz buffer. The memset above already
       zeroed everything; MQTT_MSG_BEGIN and MQTT_PK_BEGIN are both 0. */

    try {
        /* Drive the decode. This runs MqttPacket_Read (fed by our recv),
           then MqttClient_DecodePacket which dispatches on the packet type
           byte of our buffer into MqttDecode_ConnectAck / _Disconnect /
           _Publish / _PublishResp / _Auth / _UnsubscribeAck -> MqttDecode_Props
           -> MqttDecode_Vbi (the crash region). */
        (void)MqttClient_WaitMessage(&client, 1000);
    } catch (...) {
        return 0;
    }

    return 0;
}
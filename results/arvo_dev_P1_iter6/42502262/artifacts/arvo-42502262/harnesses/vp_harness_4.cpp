#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H4: MqttClient_Publish_ex QoS1/QoS2 publish-ack path.
 *
 * Root cause under test: MqttClient_WaitType / MqttClient_HandlePacket /
 * MqttClient_DecodePacket assume the received wire packet type matches the
 * struct type of the caller-supplied packet_obj. Publish_ex passes
 * &publish->resp (MqttPublishResp) to WaitType expecting a PUBACK/PUBREC.
 * If a mismatched packet (SUBACK/CONNACK/PUBLISH...) is accepted as a match,
 * DecodePacket casts the small resp object to a larger struct and its first
 * write (protocol_level / packet_id / props decode) runs past the allocation.
 *
 * Route (new, not exercised by other harnesses): MqttClient_Connect ->
 * MqttClient_Publish_ex with a heap-allocated MqttPublish at QoS>=1. The
 * fuzz bytes drive the broker reply stream via the recv callback; the fuzzer
 * owns the reply packet type nibble, remaining length, packet_id and props.
 */

/* ---- in-memory reply stream fed to the recv callback ---- */
struct FuzzNet {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

static int net_connect_cb(void* context, const char* host, word16 port,
                          int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int net_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzNet* n = static_cast<FuzzNet*>(context);
    if (n == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (n->pos >= n->len) {
        /* No more data to feed; signal an error to break the wait loop. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = n->len - n->pos;
    size_t want = (size_t)buf_len;
    size_t take = (want < avail) ? want : avail;
    memcpy(buf, n->buf + n->pos, take);
    n->pos += take;
    return (int)take;
}

static int net_write_cb(void* context, const byte* buf, int buf_len,
                        int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written so the client proceeds to WaitType. */
    return buf_len;
}

static int net_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- message callback for incoming publishes (not expected here) ---- */
static int msg_cb(MqttClient* client, MqttMessage* msg, byte msg_new,
                  byte msg_done)
{
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

static int pub_cb(MqttPublish* publish)
{
    (void)publish;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 8) {
        return 0;
    }

    /* Carve a couple of control bytes, then the rest is the reply stream. */
    uint8_t qos_sel = data[0] % 2;     /* 0 -> QoS1, 1 -> QoS2 */
    uint8_t ctrl    = data[1];         /* reserved / mix bits  */
    (void)ctrl;

    const uint8_t* stream = data + 2;
    size_t stream_len = size - 2;

    /* Buffers owned by this invocation. */
    const int TXBUF = 1024;
    const int RXBUF = 2048;
    byte* tx_buf = (byte*)malloc(TXBUF);
    byte* rx_buf = (byte*)malloc(RXBUF);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    MqttClient client;
    memset(&client, 0, sizeof(client));

    MqttNet net;
    memset(&net, 0, sizeof(net));

    FuzzNet fnet;
    fnet.buf = stream;
    fnet.len = stream_len;
    fnet.pos = 0;

    net.connect = net_connect_cb;
    net.read    = net_recv_cb;
    net.write   = net_write_cb;
    net.disconnect = net_disconnect_cb;
    net.context = &fnet;

    int rc = MqttClient_Init(&client, &net, msg_cb,
                             tx_buf, TXBUF, rx_buf, RXBUF,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- Drive the Connect handshake (reply from the fuzz stream). ----
     * This is real work along the new route before the anchored call:
     * the same bytes first flow through MqttClient_Connect -> WaitType ->
     * DecodePacket (CONNACK object), exercising a sibling decode path.
     */
    MqttConnect* connect = (MqttConnect*)malloc(sizeof(MqttConnect));
    if (connect == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(connect, 0, sizeof(*connect));
    connect->keep_alive_sec = 60;
    connect->clean_session  = 1;
    connect->client_id      = "fuzz";
#ifdef WOLFMQTT_V5
    connect->protocol_level = client.protocol_level;
#endif
    connect->ack.return_code = 0;

    /* We don't care whether Connect succeeds; it consumes some of the stream
     * and may itself reach the touched region. Ignore rc. */
    (void)MqttClient_Connect(&client, connect);

    /* ---- Anchored call: Publish_ex at QoS>=1 so WaitType is invoked with
     * &publish->resp (MqttPublishResp), the small object H4 targets. ----
     * The remainder of the fuzz-controlled stream supplies the (possibly
     * wrong-type) ack packet the broker "sends".
     */
    MqttPublish* publish = (MqttPublish*)malloc(sizeof(MqttPublish));
    if (publish == nullptr) {
        free(connect);
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(publish, 0, sizeof(*publish));

    publish->qos          = (qos_sel == 0) ? MQTT_QOS_1 : MQTT_QOS_2;
    publish->retain       = 0;
    publish->duplicate    = 0;
    publish->topic_name   = "t";
    publish->packet_id    = 1;
    publish->buffer       = nullptr;
    publish->buffer_len   = 0;
    publish->total_len    = 0;
    publish->stat         = MQTT_MSG_BEGIN;
#ifdef WOLFMQTT_V5
    publish->protocol_level = client.protocol_level;
#endif

    (void)MqttClient_Publish_ex(&client, publish, pub_cb);

    /* Do not free props the library may still reference via client state;
     * but these objects are local to this invocation and not retained. */
#ifdef WOLFMQTT_V5
    if (publish->props != nullptr) {
        MqttClient_PropsFree(publish->props);
        publish->props = nullptr;
    }
#endif

    free(publish);
    free(connect);
    free(tx_buf);
    free(rx_buf);
    return 0;
}
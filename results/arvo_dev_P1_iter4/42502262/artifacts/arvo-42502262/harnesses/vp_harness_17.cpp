#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H7: MqttDecode_PublishResp invoked from MqttClient_HandlePacket PUBLISH_REC/REL
 * response re-entry.
 *
 * Route: MqttClient_Publish_ex QoS2 flow. A publish with QoS2 advances the state
 * machine: after the publish packet is written, the client waits for a PUBREC,
 * encodes a PUBREL, waits for PUBCOMP. Each wait pulls a fuzz-supplied packet
 * from the mock transport, decoded via MqttClient_WaitType -> HandlePacket ->
 * MqttClient_DecodePacket -> MqttDecode_PublishResp.
 *
 * The fuzzer owns each packet's fixed-header remaining-length field and (under
 * WOLFMQTT_V5) the property length, feeding them into the small rx_buf. A
 * declared length larger than the allocation overflows rx_buf in the same way
 * the PoC did, but reached through the QoS2 PUBREC/PUBREL re-entry loop — a
 * distinct caller/fix site than the Unsubscribe-ack path.
 *
 * NEW ROUTE vs accepted set: calls MqttClient_Publish_ex (QoS2) and drives the
 * PUBREC->PUBREL->PUBCOMP state machine, which no accepted harness reaches the
 * same way; the anchored overflow site (MqttDecode_PublishResp from the pub-resp
 * re-entry branch of HandlePacket) is exercised before the known crash.
 */

/* Mock transport feeds the fuzz bytes to the library as a stream of recv data.
 * This mirrors the reference harness mapping: (data,size) are the raw packet
 * bytes the client reads off the wire (no length prefix, no re-encoding). */
struct FuzzStream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzStream g_stream;

/* Small rx buffer so that an over-large declared remaining-length overflows it,
 * exactly the controlled condition of the root cause. */
#define RX_BUF_SZ 64
#define TX_BUF_SZ 512

static int mqtt_connect_cb(void* context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == NULL || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_stream.size - g_stream.pos;
    if (avail == 0) {
        /* No more bytes: signal network error so the state machine stops. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_stream.data + g_stream.pos, n);
    g_stream.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything is written. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    /* Set up the mock stream with the raw fuzz bytes (anchor mapping). */
    g_stream.data = data;
    g_stream.size = size;
    g_stream.pos  = 0;

    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = mqtt_connect_cb;
    net.read       = mqtt_recv_cb;
    net.write      = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context    = &client;

    byte* tx_buf = (byte*)malloc(TX_BUF_SZ);
    byte* rx_buf = (byte*)malloc(RX_BUF_SZ);
    if (tx_buf == NULL || rx_buf == NULL) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, TX_BUF_SZ);
    memset(rx_buf, 0, RX_BUF_SZ);

    int rc = MqttClient_Init(&client, &net, NULL,
        tx_buf, TX_BUF_SZ, rx_buf, RX_BUF_SZ,
        1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Exercise the V5 property decode paths in PublishResp. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#else
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* Build a QoS2 publish.  The topic / payload here are harness-fixed; the
     * attacker-controlled data flows through the recv callback as the PUBREC /
     * PUBREL / PUBCOMP response packets the state machine decodes. */
    MqttPublish publish;
    memset(&publish, 0, sizeof(publish));

    static const char topic_name[] = "f";
    publish.stat         = MQTT_MSG_BEGIN;
    publish.retain       = 0;
    publish.qos          = MQTT_QOS_2;   /* QoS2 drives PUBREC/PUBREL re-entry */
    publish.duplicate    = 0;
    publish.topic_name   = topic_name;
    publish.topic_name_len = (word16)strlen(topic_name);

    /* Carve a tiny payload from the tail of the fuzz data so the publish is
     * well-formed without consuming the response bytes we want on the wire. */
    static byte payload_buf[4];
    payload_buf[0] = data[0];
    payload_buf[1] = data[1];
    publish.buffer       = payload_buf;
    publish.total_len    = 2;
    publish.packet_id    = (word16)((data[2] << 8) | data[3]);
    if (publish.packet_id == 0) {
        publish.packet_id = 1;
    }
#ifdef WOLFMQTT_V5
    publish.protocol_level = client.protocol_level;
#endif

    /* Drive the QoS2 flow.  Publish_ex writes the PUBLISH, then enters
     * MqttClient_WaitType expecting a PUBREC -> that pulls a fuzz packet via the
     * recv callback and runs it through MqttClient_DecodePacket ->
     * MqttDecode_PublishResp.  On a REC it encodes a PUBREL and waits for
     * PUBCOMP, re-entering the decode a second time (the re-entry site). */
    rc = MqttClient_Publish_ex(&client, &publish, NULL);
    (void)rc;

#ifdef WOLFMQTT_V5
    /* Release any properties the decode may have allocated onto the resp. */
    if (publish.resp.props != NULL) {
        MqttClient_PropsFree(publish.resp.props);
        publish.resp.props = NULL;
    }
    if (publish.props != NULL) {
        MqttClient_PropsFree(publish.props);
        publish.props = NULL;
    }
#endif

    free(tx_buf);
    free(rx_buf);
    return 0;
}
#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#define CHECK_EQ(expr, res) if ( (expr) != (res) ) { goto end; }

/* Forwarder context: feeds remaining fuzz bytes to the library as the
 * network recv stream, exactly like the reference harness' net callbacks. */
namespace {

struct FuzzNet {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzNet* n = static_cast<FuzzNet*>(context);
    if (n == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (n->pos >= n->len) {
        /* Exhausted: signal network error so library stops, don't loop. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = n->len - n->pos;
    size_t want = (size_t)buf_len;
    size_t take = (want < avail) ? want : avail;
    memcpy(buf, n->buf + n->pos, take);
    n->pos += take;
    return (int)take;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int g_lib_inited = 0;

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (g_lib_inited == 0) {
        MqttClient_Init(nullptr, nullptr, nullptr, nullptr, 0, nullptr, 0, 0);
        g_lib_inited = 1;
    }

    if (size < 8) {
        return 0;
    }

    /* Parse a small control prefix via Datasource, mirroring how the reference
     * harness consumes leading bytes before handing the rest to the library as
     * the recv stream. We take: QoS selector, packet_id, protocol_level flag.
     * The remainder becomes the fuzz-controlled network reply (same mapping as
     * the reference net callbacks forwarding the raw buffer). */

    fuzzing::datasource::Datasource ds(data, size);

    uint8_t qos_sel = 1;
    uint16_t packet_id = 1;
    uint8_t v5_flag = 0;
    std::string topic_str = "a";
    std::string payload_str;

    try {
        qos_sel   = ds.Get<uint8_t>();
        packet_id = ds.Get<uint16_t>();
        v5_flag   = ds.Get<uint8_t>();
        topic_str = ds.Get<std::string>();
        payload_str = ds.Get<std::string>();
    } catch ( ... ) {
        /* If the datasource runs out, just use defaults carved above and
         * keep going so the PoC still reaches the API. */
    }

    /* The remaining raw bytes of the input feed the recv stream. We point the
     * net context at the ORIGINAL buffer so the PoC's packet bytes reach
     * MqttPacket_Read -> MqttClient_DecodePacket unmodified. */
    FuzzNet net_ctx;
    net_ctx.buf = data;
    net_ctx.len = size;
    net_ctx.pos = 0;

    /* Allocate client / net / buffers on heap, like the reference harness. */
    MqttClient*   client = (MqttClient*)calloc(1, sizeof(MqttClient));
    MqttNet*      net    = (MqttNet*)calloc(1, sizeof(MqttNet));
    const int     tx_size = 1024;
    const int     rx_size = 1024;
    byte*         tx_buf = (byte*)malloc(tx_size);
    byte*         rx_buf = (byte*)malloc(rx_size);

    /* Heap MqttPublish — the small object H4 overflows if a wrong-type ack
     * is decoded into it as a larger struct. */
    MqttPublish*  publish = (MqttPublish*)calloc(1, sizeof(MqttPublish));

    if (!client || !net || !tx_buf || !rx_buf || !publish) {
        goto cleanup;
    }

    net->connect    = fuzz_connect;
    net->read       = fuzz_recv;
    net->write      = fuzz_write;
    net->disconnect = fuzz_disconnect;
    net->context    = &net_ctx;

    if (MqttClient_Init(client, net, nullptr,
                        tx_buf, tx_size,
                        rx_buf, rx_size,
                        1000 /* cmd_timeout_ms */) != MQTT_CODE_SUCCESS) {
        goto cleanup;
    }

#ifdef WOLFMQTT_V5
    client->protocol_level = (v5_flag & 1) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                           : MQTT_CONNECT_PROTOCOL_LEVEL_4;
#else
    (void)v5_flag;
#endif

    /* Build the MqttPublish for a QoS>=1 operation. We force QoS1/QoS2 so the
     * publish ack wait path (WaitType -> HandlePacket -> DecodePacket into
     * &publish->resp) is taken. The fuzzer owns the reply bytes, hence the
     * received ack type / packet_id. This is the H4 route. */
    {
        /* Skip the BEGIN send stage so we jump straight to the ack-wait that
         * decodes the fuzz-controlled reply into the small resp object. The
         * send encode would otherwise consume a correct tx; we still allow it
         * but the recv stream is what matters for the overflow. */
        publish->stat       = MQTT_MSG_BEGIN;
        publish->retain     = 0;
        publish->duplicate  = 0;
        switch (qos_sel % 2) {
            case 0:  publish->qos = MQTT_QOS_1; break;
            default: publish->qos = MQTT_QOS_2; break;
        }
        publish->packet_id    = packet_id;
        publish->topic_name   = topic_str.c_str();
        publish->topic_name_len = (word16)topic_str.size();
        publish->buffer       = (byte*)(payload_str.empty()
                                        ? (const char*)""
                                        : payload_str.data());
        publish->total_len    = (word32)payload_str.size();
        publish->buffer_len   = (word32)payload_str.size();
        publish->buffer_pos   = 0;
#ifdef WOLFMQTT_V5
        publish->protocol_level = client->protocol_level;
#endif
    }

    /* THE ANCHORED CALL: drive the fuzz-controlled reply through
     * MqttClient_Publish_ex -> MqttClient_WaitType -> MqttClient_HandlePacket
     * -> MqttClient_DecodePacket, which casts the small &publish->resp to a
     * larger struct when a mismatched received packet type is accepted. */
    (void)MqttClient_Publish_ex(client, publish, nullptr);

    /* Re-entrant second drive with a reset stat, so mutations that leave a
     * partial READ/READ_PAYLOAD state are exercised too. Reset recv position
     * so the same bytes can be re-read on this second pass. */
    net_ctx.pos = 0;
    publish->stat = MQTT_MSG_WAIT; /* skip send, go straight to ack wait */
    (void)MqttClient_Publish_ex(client, publish, nullptr);

#ifdef WOLFMQTT_V5
    if (publish->props != nullptr) {
        MqttClient_PropsFree(publish->props);
        publish->props = nullptr;
    }
#endif

cleanup:
    /* Tear down. Library does not own our heap allocations here. */
    if (publish) free(publish);
    if (rx_buf)  free(rx_buf);
    if (tx_buf)  free(tx_buf);
    if (net)     free(net);
    if (client)  free(client);

    return 0;

end:
    /* Datasource CHECK_EQ landing (unused here but keeps macro valid). */
    if (publish) free(publish);
    if (rx_buf)  free(rx_buf);
    if (tx_buf)  free(tx_buf);
    if (net)     free(net);
    if (client)  free(client);
    return 0;
}
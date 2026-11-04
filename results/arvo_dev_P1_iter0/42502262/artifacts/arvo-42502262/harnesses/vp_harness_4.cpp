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
 * Sibling-bug harness for the heap-buffer-overflow originally reported at
 * MqttClient_DecodePacket (src/mqtt_client.c:355) reached via
 * MqttClient_Unsubscribe -> MqttClient_WaitType -> MqttClient_HandlePacket.
 *
 * Root cause: MqttClient_DecodePacket / the MqttDecode_* routines trust
 * client->packet.buf_len (the length returned from MqttPacket_Read, which here
 * is attacker-controlled via the recv callback) and decode the raw rx_buf
 * accordingly, without properly bounding writes against the rx_buf allocation
 * when the declared remaining-length / field lengths exceed what was really
 * received. The reference fuzzer's unsubscribe() path allocates an rx buffer
 * (fuzzer.cpp:276) then drives MqttClient_Unsubscribe which reads attacker
 * bytes back through recv and decodes them, overflowing the buffer.
 *
 * This harness keeps the SAME bytes-to-API mapping as the reference harness
 * (the raw fuzz bytes become the data streamed back through the recv
 * callback, fed verbatim with no re-encoding), anchors on the Unsubscribe
 * path (an UNSUBSCRIBE_ACK wait), and then EXPLORES sibling entry points that
 * share the same MqttClient_WaitType -> MqttClient_DecodePacket core:
 * Subscribe, Ping, Publish, WaitMessage. Mutations of the recorded PoC vary
 * the packet bytes handed to the decoder.
 */

namespace {

struct RecvState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

// recv callback: feed the fuzz bytes back as if they came from the network.
int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    RecvState* st = static_cast<RecvState*>(context);
    if (st == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (st->pos >= st->size) {
        /* No more data: signal error so the client stops waiting. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = st->size - st->pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, st->data + st->pos, n);
    st->pos += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* Pretend the full packet was written so the client proceeds to wait. */
    return buf_len;
}

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least a couple of bytes: one selector + packet material. */
    if (size < 2) {
        return 0;
    }

    /* First byte selects which public entry path we drive the decoder through.
     * The rest is streamed verbatim through the recv callback (same mapping as
     * the reference harness: raw bytes -> network input, no re-encoding). */
    const uint8_t selector = data[0];
    const uint8_t* payload = data + 1;
    const size_t payload_size = size - 1;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    RecvState rstate;
    rstate.data = payload;
    rstate.size = payload_size;
    rstate.pos = 0;

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &rstate;

    /* Modest buffer sizes: deliberately matching the "small rx buffer, big
     * declared length" shape that exposes the overflow in DecodePacket. */
    const int tx_len = 1024;
    const int rx_len = 1024;
    std::vector<byte> tx_buf(tx_len);
    std::vector<byte> rx_buf(rx_len);

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), tx_len,
                             rx_buf.data(), rx_len,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

    /* Mark the network as "connected" so the client attempts real I/O instead
     * of bailing early. */
#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* We skip MqttClient_NetConnect (it would try a real socket). The read/
     * write callbacks above satisfy the client without a live socket. */

    switch (selector % 5) {
        case 0: {
            /* ANCHOR: the original crash path. */
            MqttUnsubscribe unsub;
            memset(&unsub, 0, sizeof(unsub));
            MqttTopic topics[1];
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = "a";
            unsub.packet_id = 1;
            unsub.topic_count = 1;
            unsub.topics = topics;
            unsub.stat = MQTT_MSG_BEGIN;
            rc = MqttClient_Unsubscribe(&client, &unsub);
            (void)rc;
#ifdef WOLFMQTT_V5
            if (unsub.ack.props != NULL) {
                /* already freed internally on success; guard double-free */
            }
#endif
            break;
        }
        case 1: {
            /* SIBLING: Subscribe shares WaitType -> DecodePacket core. */
            MqttSubscribe sub;
            memset(&sub, 0, sizeof(sub));
            MqttTopic topics[1];
            memset(topics, 0, sizeof(topics));
            topics[0].topic_filter = "a";
            topics[0].qos = MQTT_QOS_0;
            sub.packet_id = 1;
            sub.topic_count = 1;
            sub.topics = topics;
            sub.stat = MQTT_MSG_BEGIN;
            rc = MqttClient_Subscribe(&client, &sub);
            (void)rc;
            break;
        }
        case 2: {
            /* SIBLING: Ping. */
            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            ping.stat = MQTT_MSG_BEGIN;
            rc = MqttClient_Ping_ex(&client, &ping);
            (void)rc;
            break;
        }
        case 3: {
            /* SIBLING: Publish drives the PUBLISH decode + read-payload path. */
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            pub.packet_id = 1;
            pub.topic_name = "a";
            pub.qos = MQTT_QOS_1;
            pub.stat = MQTT_MSG_BEGIN;
            /* small/empty payload so the encode side succeeds and we proceed
             * to wait for the ack, which runs the decoder on fuzz bytes. */
            static byte pbuf[4] = {0};
            pub.buffer = pbuf;
            pub.total_len = 0;
            rc = MqttClient_Publish_ex(&client, &pub, NULL);
            (void)rc;
            break;
        }
        case 4: {
            /* SIBLING: WaitMessage_ex decodes an arbitrary incoming packet
             * directly, exercising DecodePacket for every packet type the
             * attacker chooses via the first bytes of the stream. */
            MqttObject obj;
            memset(&obj, 0, sizeof(obj));
            rc = MqttClient_WaitMessage_ex(&client, &obj, 1000);
            (void)rc;
            break;
        }
    }

    /* Teardown. Do not NetDisconnect with a live socket (there is none). */
    MqttClient_DeInit(&client);

    return 0;
}
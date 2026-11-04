#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H7: MqttPacket_Read -> MqttDecode_Vbi (fixed-header remaining-length VBI).
 *
 * Route taken here is deliberately DIFFERENT from the accepted set:
 *   - we drive the input through MqttClient_Subscribe(), which is a public
 *     entry point NOT in the already-called list. MqttClient_Subscribe()
 *     encodes & "sends" a SUBSCRIBE and then calls MqttClient_WaitType()
 *     to wait for the SUBACK; that WaitType -> MqttPacket_Read reads our
 *     fuzz bytes as the response and runs MqttDecode_Vbi on the
 *     fixed-header remaining length directly out of client->rx_buf.
 *
 * The response bytes are our fuzz input, fed verbatim (no length prefix, no
 * re-encoding) through an in-memory recv callback, exactly mirroring the
 * reference harness's bytes->network mapping — so the recorded PoC remains a
 * valid seed. The fixed header's first byte and continuation-bit VBI bytes
 * are left entirely to the fuzzer, so the (buf_len vs rc+1) bound in
 * MqttDecode_Vbi is exercised with attacker-controlled short buffers.
 */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FuzzState g_fs;

/* in-memory recv: hand out the fuzz bytes a slice at a time */
static int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_fs.off <= g_fs.size) ? (g_fs.size - g_fs.off) : 0;
    if (avail == 0) {
        /* No more input: signal error so the client stops cleanly. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_fs.data + g_fs.off, n);
    g_fs.off += n;
    return (int)n;
}

static int mqtt_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int mqtt_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Persistent library objects, initialized once. */
struct Lib {
    MqttClient client;
    MqttNet    net;
    byte       tx_buf[1024];
    byte       rx_buf[1024];
    bool       ok;

    Lib() : ok(false) {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));
        memset(tx_buf, 0, sizeof(tx_buf));
        memset(rx_buf, 0, sizeof(rx_buf));

        net.connect = mqtt_connect;
        net.read    = mqtt_recv;
        net.write   = mqtt_write;
        net.disconnect = mqtt_disconnect;
        net.context = nullptr;

        int rc = MqttClient_Init(&client, &net, nullptr,
                                 tx_buf, (int)sizeof(tx_buf),
                                 rx_buf, (int)sizeof(rx_buf),
                                 1000 /* cmd timeout ms */);
        if (rc == MQTT_CODE_SUCCESS) {
            ok = true;
        }
#ifdef WOLFMQTT_V5
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
    }
};

static Lib* g_lib = nullptr;

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    if (g_lib == nullptr) {
        g_lib = new Lib();
    }
    if (!g_lib->ok) return 0;

    MqttClient* client = &g_lib->client;

    /* Reset per-input packet/parse state so each run starts clean. */
    client->packet.stat = MQTT_PK_BEGIN;
    client->msg.stat = MQTT_MSG_BEGIN;
    client->read.pos = 0;
    client->read.total = 0;
    memset(g_lib->rx_buf, 0, sizeof(g_lib->rx_buf));

    /* Feed the fuzz bytes verbatim as the inbound network stream. */
    g_fs.data = data;
    g_fs.size = size;
    g_fs.off  = 0;

    /*
     * New route: drive a SUBSCRIBE whose wait-for-SUBACK forces
     * MqttPacket_Read over our attacker-controlled fixed-header VBI.
     * The subscribe object must be zeroed; its MqttMsgStat (first member)
     * governs the state machine inside WaitType.
     */
    MqttSubscribe subscribe;
    memset(&subscribe, 0, sizeof(subscribe));

    MqttTopic topic;
    memset(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos = MQTT_QOS_0;

    subscribe.packet_id = (word16)(((unsigned)data[0] << 8) | data[1]);
    subscribe.topic_count = 1;
    subscribe.topics = &topic;
#ifdef WOLFMQTT_V5
    subscribe.protocol_level = client->protocol_level;
#endif

    int rc = MqttClient_Subscribe(client, &subscribe);
    (void)rc;

#ifdef WOLFMQTT_V5
    /* Do not free what the library still owns elsewhere, but the props
     * attached to this stack object are ours to release if present. */
    if (subscribe.props != NULL) {
        MqttProps_Free(subscribe.props);
        subscribe.props = NULL;
    }
    if (subscribe.ack.props != NULL) {
        MqttProps_Free(subscribe.ack.props);
        subscribe.ack.props = NULL;
    }
#endif

    return 0;
}
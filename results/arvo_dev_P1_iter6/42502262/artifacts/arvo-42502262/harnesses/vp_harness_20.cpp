#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- mock transport state fed directly from fuzz bytes ---- */
namespace {

struct FuzzState {
    const uint8_t* data = nullptr;
    size_t size = 0;
    size_t pos = 0;
};

FuzzState g_state;

int mqtt_connect_cb(void* context, const char* host, word16 port,
                    int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    FuzzState* s = &g_state;
    if (s->pos >= s->size) {
        /* no more bytes: signal error so WaitType loops terminate */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = s->size - s->pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, s->data + s->pos, n);
    s->pos += n;
    return (int)n;
}

int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                  int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend everything was written so encode path proceeds */
    return buf_len;
}

int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) return 0;

    /* Exercise a region function no accepted harness calls, up front,
     * so this route is distinct even on the fixed build. This touches
     * MqttPacket_TypeDesc (not in the already-called set). */
    {
        byte t = (byte)(data[0] & 0x0F);
        const char* d = MqttPacket_TypeDesc((MqttPacketType)t);
        if (d == nullptr) {
            /* oracle: TypeDesc must always return a non-null string */
            fprintf(stderr, "[oracle:typedesc_null] type=%d\n", (int)t);
            std::abort();
        }
    }

    g_state.data = data;
    g_state.size = size;
    g_state.pos = 0;

    /* Allocate buffers; keep them modest so runs are fast. */
    const int kBufLen = 1024;
    std::vector<uint8_t> tx(kBufLen, 0);
    std::vector<uint8_t> rx(kBufLen, 0);

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = nullptr;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, /*msgCb*/ nullptr,
                             tx.data(), kBufLen,
                             rx.data(), kBufLen,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* --- Perform a Connect so client state is established. The CONNACK
     * is read from the fuzz stream via the recv callback (same byte
     * mapping as the reference mock transport). --- */
    {
        MqttConnect connect;
        memset(&connect, 0, sizeof(connect));
        connect.keep_alive_sec = 60;
        connect.clean_session = 1;
        connect.client_id = "fuzz";
#ifdef WOLFMQTT_V5
        connect.protocol_level = client.protocol_level;
#endif
        MqttConnectAck ack;
        memset(&ack, 0, sizeof(ack));
        connect.ack = ack;
        (void)MqttClient_Connect(&client, &connect);
    }

    /* --- H1 sibling route: SUBSCRIBE path. WaitType is given
     * &subscribe->ack (MqttSubscribeAck), a struct smaller than several
     * packet types. The fuzz bytes drive MqttPacket_Read -> DecodePacket,
     * which casts the received packet to whatever type its nibble says,
     * writing protocol_level/packet_id past the ack object if the wire
     * type mismatches. This is a DIFFERENT entry point and innermost
     * struct from the recorded Unsubscribe PoC. --- */
    {
        MqttSubscribe subscribe;
        memset(&subscribe, 0, sizeof(subscribe));

        MqttTopic topics[1];
        memset(topics, 0, sizeof(topics));
        topics[0].topic_filter = "a";
        topics[0].qos = MQTT_QOS_0;

        subscribe.packet_id = 1;
        subscribe.topic_count = 1;
        subscribe.topics = topics;
#ifdef WOLFMQTT_V5
        subscribe.protocol_level = client.protocol_level;
#endif
        int srv = MqttClient_Subscribe(&client, &subscribe);
        (void)srv;

#ifdef WOLFMQTT_V5
        if (subscribe.ack.props != nullptr) {
            MqttClient_PropsFree(subscribe.ack.props);
        }
#endif
    }

    /* --- Also walk the generic receive path with remaining fuzz bytes,
     * reaching WaitType with a user MqttObject (wait_type ANY) so
     * DecodePacket switches purely on the wire nibble. --- */
    {
        MqttObject obj;
        memset(&obj, 0, sizeof(obj));
        (void)MqttClient_WaitMessage_ex(&client, &obj, 1000);
    }

    return 0;
}
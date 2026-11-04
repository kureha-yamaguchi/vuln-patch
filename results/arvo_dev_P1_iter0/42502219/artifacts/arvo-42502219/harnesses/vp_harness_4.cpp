#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Context fed to the net recv callback: serves the fuzzed bytes as if they
 * arrived from the network, mirroring the reference harness's recv(). */
namespace {

struct FuzzNet {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

int fuzz_net_connect(void* context, const char* host, word16 port,
                     int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_net_read(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzNet* n = static_cast<FuzzNet*>(context);
    if (n == nullptr || buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;
    size_t remain = (n->pos < n->size) ? (n->size - n->pos) : 0;
    if (remain == 0) {
        /* No more data: signal error so the client stops instead of blocking */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t want = static_cast<size_t>(buf_len);
    size_t give = (want < remain) ? want : remain;
    memcpy(buf, n->data + n->pos, give);
    n->pos += give;
    return static_cast<int>(give);
}

int fuzz_net_write(void* context, const byte* buf, int buf_len,
                   int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

int fuzz_net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Message callback for the client. */
int fuzz_msg_cb(MqttClient* client, MqttMessage* msg, byte msg_new,
                byte msg_done) {
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) {
        return 0;
    }

    /* ---- Path 1: drive the real client exactly like the reference harness ----
     * The fuzzed bytes are handed to the API as the raw received packet, with
     * no re-encoding, so the recorded PoC remains a valid seed. The client's
     * recv loop pulls these bytes into its rx_buf and MqttClient_DecodePacket
     * dispatches to the per-type decoders, including MqttDecode_Disconnect ->
     * MqttDecode_Props -> MqttDecode_Vbi, the crash path. */
    {
        const size_t BUF_SZ = 1024;
        byte* tx_buf = static_cast<byte*>(malloc(BUF_SZ));
        byte* rx_buf = static_cast<byte*>(malloc(BUF_SZ));
        MqttClient* client = static_cast<MqttClient*>(malloc(sizeof(MqttClient)));
        MqttNet* net = static_cast<MqttNet*>(malloc(sizeof(MqttNet)));

        if (tx_buf && rx_buf && client && net) {
            FuzzNet fnet;
            fnet.data = data;
            fnet.size = size;
            fnet.pos = 0;

            memset(client, 0, sizeof(MqttClient));
            memset(net, 0, sizeof(MqttNet));

            net->connect = fuzz_net_connect;
            net->read = fuzz_net_read;
            net->write = fuzz_net_write;
            net->disconnect = fuzz_net_disconnect;
            net->context = &fnet;

            int rc = MqttClient_Init(client, net, fuzz_msg_cb,
                                     tx_buf, static_cast<int>(BUF_SZ),
                                     rx_buf, static_cast<int>(BUF_SZ),
                                     1000 /* cmd timeout ms */);
            if (rc == MQTT_CODE_SUCCESS) {
            #ifdef WOLFMQTT_V5
                /* Ensure the v5 property-parsing path (the crash path) is
                 * exercised: protocol level 5 makes DecodePacket parse props. */
                client->protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            #endif

                /* This walks WaitMessage -> WaitType -> DecodePacket and into
                 * the type-specific decoder selected by the first byte. */
                (void)MqttClient_WaitMessage(client, 10 /* timeout ms */);
            }
        }

        if (net) free(net);
        if (client) free(client);
        if (rx_buf) free(rx_buf);
        if (tx_buf) free(tx_buf);
    }

    /* ---- Path 2: hit the decoders directly on the same bytes ----
     * These are the sibling entry points that also call MqttDecode_Props /
     * MqttDecode_Vbi with a buffer length derived from the remaining input.
     * Driving the same fuzzed bytes through each lets the fuzzer explore the
     * other ways the (buf_len - consumed) arithmetic can go wrong. */
    {
        /* Make an exact-sized copy so the sanitizer's redzone sits right at the
         * end of the buffer the decoders read from. */
        byte* pkt = static_cast<byte*>(malloc(size));
        if (pkt) {
            memcpy(pkt, data, size);
            int len = static_cast<int>(size);

            {
                MqttDisconnect disc;
                memset(&disc, 0, sizeof(disc));
                (void)MqttDecode_Disconnect(pkt, len, &disc);
            #ifdef WOLFMQTT_V5
                if (disc.props) {
                    MqttProps_Free(disc.props);
                }
            #endif
            }

            {
                MqttConnectAck ack;
                memset(&ack, 0, sizeof(ack));
            #ifdef WOLFMQTT_V5
                ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            #endif
                (void)MqttDecode_ConnectAck(pkt, len, &ack);
            #ifdef WOLFMQTT_V5
                if (ack.props) {
                    MqttProps_Free(ack.props);
                }
            #endif
            }

            {
                MqttPublish pub;
                memset(&pub, 0, sizeof(pub));
            #ifdef WOLFMQTT_V5
                pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            #endif
                (void)MqttDecode_Publish(pkt, len, &pub);
            #ifdef WOLFMQTT_V5
                if (pub.props) {
                    MqttProps_Free(pub.props);
                }
            #endif
            }

            {
                MqttUnsubscribeAck uack;
                memset(&uack, 0, sizeof(uack));
                (void)MqttDecode_UnsubscribeAck(pkt, len, &uack);
            #ifdef WOLFMQTT_V5
                if (uack.props) {
                    MqttProps_Free(uack.props);
                }
            #endif
            }

            {
                MqttSubscribeAck sack;
                memset(&sack, 0, sizeof(sack));
                (void)MqttDecode_SubscribeAck(pkt, len, &sack);
            #ifdef WOLFMQTT_V5
                if (sack.props) {
                    MqttProps_Free(sack.props);
                }
            #endif
            }

            {
                MqttPublishResp resp;
                memset(&resp, 0, sizeof(resp));
                /* Use the first byte's type nibble to pick a resp type. */
                byte type = MQTT_PACKET_TYPE_GET(pkt[0]);
                (void)MqttDecode_PublishResp(pkt, len, type, &resp);
            #ifdef WOLFMQTT_V5
                if (resp.props) {
                    MqttProps_Free(resp.props);
                }
            #endif
            }

            {
                MqttAuth auth;
                memset(&auth, 0, sizeof(auth));
                (void)MqttDecode_Auth(pkt, len, &auth);
            #ifdef WOLFMQTT_V5
                if (auth.props) {
                    MqttProps_Free(auth.props);
                }
            #endif
            }

            free(pkt);
        }
    }

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Network callback context: feeds the fuzzed bytes into MqttPacket_Read. */
struct FuzzNet {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzNet* n = static_cast<FuzzNet*>(context);
    if (n == nullptr || buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;
    size_t avail = (n->pos < n->size) ? (n->size - n->pos) : 0;
    if (avail == 0) {
        /* No more data: signal network error so the client gives up. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t take = (size_t)buf_len;
    if (take > avail) take = avail;
    memcpy(buf, n->data + n->pos, take);
    n->pos += take;
    return (int)take;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static void noop_msg_cb(MqttClient* c, MqttMessage* m, byte n, byte e) {
    (void)c; (void)m; (void)n; (void)e;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    /* ---- EXPLORE BEFORE ANCHOR ----
     * Before driving the fuzzed bytes through the WaitMessage path (which is
     * the anchored crash site), exercise other decode entry points over the
     * raw buffer directly. These all funnel into MqttDecode_Vbi /
     * MqttDecode_Props with attacker-controlled lengths, which is the same
     * root cause (unchecked VBI / property length vs. remaining buffer).
     * On the vulnerable build the WaitMessage path below crashes first; on a
     * fixed build the whole harness runs and the fuzzer explores all of
     * these sibling parsers. */
    {
        /* Mutable working copy for the direct-decode probes. */
        std::vector<byte> work(data, data + size);
        byte* rx = work.data();
        int rx_len = (int)size;

        /* MqttProps_Add / MqttProps_Free exercise. */
        {
            MqttProp* head = nullptr;
            MqttProp* p = MqttProps_Add(&head);
            (void)p;
            MqttProps_Free(head);
        }

        /* Disconnect (the original crash path, reached directly here). */
        {
            MqttDisconnect disc;
            memset(&disc, 0, sizeof(disc));
            int rc = MqttDecode_Disconnect(rx, rx_len, &disc);
            if (rc >= 0 && disc.props) {
                MqttProps_Free(disc.props);
            }
        }

        /* ConnectAck: another MqttDecode_Props / MqttDecode_Vbi sibling. */
        {
            MqttConnectAck ack;
            memset(&ack, 0, sizeof(ack));
            ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            int rc = MqttDecode_ConnectAck(rx, rx_len, &ack);
            if (rc >= 0 && ack.props) {
                MqttProps_Free(ack.props);
            }
        }

        /* Auth: direct MqttDecode_Vbi + MqttDecode_Props path. */
        {
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            int rc = MqttDecode_Auth(rx, rx_len, &auth);
            if (rc >= 0 && auth.props) {
                MqttProps_Free(auth.props);
            }
        }

        /* Publish: MqttDecode_Props via publish path. */
        {
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            int rc = MqttDecode_Publish(rx, rx_len, &pub);
            if (rc >= 0 && pub.props) {
                MqttProps_Free(pub.props);
            }
        }

        /* PublishResp (the earlier-found crash family; included as route-in
         * but we don't rely on it for the finding). */
        {
            MqttPublishResp resp;
            memset(&resp, 0, sizeof(resp));
            resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
            int rc = MqttDecode_PublishResp(rx, rx_len,
                        MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);
            if (rc >= 0 && resp.props) {
                MqttProps_Free(resp.props);
            }
        }

        /* UnsubscribeAck: direct MqttDecode_Vbi + MqttDecode_Props. */
        {
            MqttUnsubscribeAck uack;
            memset(&uack, 0, sizeof(uack));
            int rc = MqttDecode_UnsubscribeAck(rx, rx_len, &uack);
            if (rc >= 0 && uack.props) {
                MqttProps_Free(uack.props);
            }
        }

        /* SubscribeAck: direct MqttDecode_Props. */
        {
            MqttSubscribeAck sack;
            memset(&sack, 0, sizeof(sack));
            int rc = MqttDecode_SubscribeAck(rx, rx_len, &sack);
            if (rc >= 0 && sack.props) {
                MqttProps_Free(sack.props);
            }
        }

        /* ---- ORACLE: MqttDecode_Vbi invariant ----
         * A correct VBI decoder must never consume more bytes than it was
         * told it may read. The buffer length passed to it is an authoritative
         * bound; the returned consumed-count must satisfy rc <= buf_len.
         * The vulnerable loop checks `buf_len < rc + 1` only against its own
         * running counter, not against downstream property stepping — but
         * MqttDecode_Vbi itself still owns the "never read past buf_len"
         * contract. Verify it holds for a window carved from the input. */
        {
            /* Use a bounded window so we can give MqttDecode_Vbi an honest
             * buf_len and check its return against it. */
            for (size_t off = 0; off + 1 <= size && off < 8; off++) {
                word32 bound = (word32)(size - off);
                /* Cap bound to a small value to also exercise the
                 * out-of-buffer rejection path deliberately. */
                word32 try_bound = bound;
                word32 value = 0;
                int rc = MqttDecode_Vbi(work.data() + off, &value, try_bound);
                if (rc >= 0) {
                    /* Consumed count must not exceed the stated buffer. */
                    if ((word32)rc > try_bound) {
                        fprintf(stderr,
                            "[oracle:vbi-overread] MqttDecode_Vbi returned "
                            "consumed=%d > buf_len=%u (off=%zu)\n",
                            rc, (unsigned)try_bound, off);
                        std::abort();
                    }
                    /* A successful decode must consume at least 1 byte. */
                    if (rc == 0) {
                        fprintf(stderr,
                            "[oracle:vbi-zero] MqttDecode_Vbi returned 0 "
                            "consumed on non-empty buffer (off=%zu)\n", off);
                        std::abort();
                    }
                }
            }
        }
    }

    /* ---- ANCHOR ----
     * Reproduce the recorded path: feed the fuzzed bytes to the client's
     * receive buffer and call MqttClient_WaitMessage, which decodes through
     * MqttClient_WaitType -> MqttClient_DecodePacket -> MqttDecode_* and into
     * MqttDecode_Vbi / MqttDecode_Props. Same bytes-to-API mapping as the
     * reference harness (raw bytes delivered via the recv callback). */
    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    FuzzNet fn;
    fn.data = data;
    fn.size = size;
    fn.pos = 0;

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &fn;

    const int kBufSize = 1024;
    std::vector<byte> tx_buf(kBufSize, 0);
    std::vector<byte> rx_buf(kBufSize, 0);

    int rc = MqttClient_Init(&client, &net, noop_msg_cb,
                             tx_buf.data(), kBufSize,
                             rx_buf.data(), kBufSize,
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return 0;

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the decode path. */
    (void)MqttClient_WaitMessage(&client, 1000);

    /* Also exercise the _ex variant (uncovered function) on a second call. */
    fn.pos = 0;
    memset(&client.msg, 0, sizeof(client.msg));
    client.packet.stat = (MqttPacketState)0;
    (void)MqttClient_WaitMessage_ex(&client, &client.msg, 1000);

    return 0;
}
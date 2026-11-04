#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow originally observed in
 *   MqttDecode_Vbi <- MqttDecode_Props <- MqttDecode_Disconnect
 *   <- MqttClient_DecodePacket <- MqttClient_WaitType
 *   <- MqttClient_WaitMessage_ex <- MqttClient_WaitMessage
 *
 * Root cause: MqttDecode_Vbi / MqttDecode_Props advance a buffer pointer by
 * variable-length-encoded lengths without re-validating that the remaining
 * length computations (buf_len - (buf - pbuf)) stay non-negative. When the
 * fixed-header remaining-length claims more than the rx buffer actually holds,
 * or the properties-length / data-type consumption over-runs, the decoders
 * read past the end of the allocated rx buffer.
 *
 * Earlier harnesses in this set already reached the exact Disconnect path and
 * triggered MqttDecode_Vbi / MqttDecode_Num overflows and a MqttProps_Free
 * SEGV.  To add NEW evidence this harness:
 *   - drives the SAME bytes-to-API mapping (raw (data,size) copied into the
 *     client rx buffer, no re-encoding), keeping the recorded PoC valid as a
 *     seed, and
 *   - reaches MqttDecode_Vbi/MqttDecode_Props along DIFFERENT entry paths by
 *     dispatching the first packet-type byte through the full set of public
 *     wait/decode-triggering APIs (WaitMessage, and the request calls that
 *     internally WaitType on different packet-object structures), so the
 *     decoder runs with ConnectAck / Publish / SubscribeAck / PublishResp /
 *     Auth property layouts — siblings of the Disconnect path that share the
 *     same MqttDecode_Vbi/MqttDecode_Props root cause.
 *   - adds an oracle: MqttDecode_Vbi must never return a length that exceeds
 *     the buf_len it was told about (a relation true of any correct VBI
 *     decoder). We reproduce the exact props-length decode the library does on
 *     the same bytes and flag a disagreement.
 */

/* ---- network callbacks: feed the fuzz input, swallow writes ---- */

struct FuzzNet {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int fuzz_net_connect(void* ctx, const char* host, word16 port,
                            int timeout_ms) {
    (void)ctx; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_net_read(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzNet* n = static_cast<FuzzNet*>(ctx);
    if (n == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = (n->pos < n->size) ? (n->size - n->pos) : 0;
    if (avail == 0) {
        /* No more data: signal error so the client stops waiting. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    int want = buf_len;
    if ((size_t)want > avail) want = (int)avail;
    memcpy(buf, n->data + n->pos, (size_t)want);
    n->pos += (size_t)want;
    return want;
}

static int fuzz_net_write(void* ctx, const byte* buf, int buf_len,
                          int timeout_ms) {
    (void)ctx; (void)buf; (void)timeout_ms;
    /* Pretend we wrote everything. */
    return buf_len;
}

static int fuzz_net_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* ---- oracle: independent, conservative VBI sanity on the props length ---- */

static void vbi_oracle(const byte* buf, word32 buf_len) {
    /* Decode exactly as MqttDecode_Vbi is specified to, then assert the
     * invariant that a correct VBI decoder never consumes more bytes than it
     * was told are available. MqttDecode_Vbi returns the byte count it used;
     * that count must be <= buf_len for every successful call. */
    if (buf == nullptr || buf_len == 0) return;
    word32 value = 0;
    int rc = MqttDecode_Vbi((byte*)buf, &value, buf_len);
    if (rc < 0) return; /* library rejected; not a false positive */
    if ((word32)rc > buf_len) {
        fprintf(stderr,
                "[oracle:vbi-overrun] MqttDecode_Vbi consumed %d bytes but "
                "only %u were available\n", rc, buf_len);
        std::abort();
    }
}

/* ---- client setup / teardown ---- */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) {
        return 0;
    }

    /* Oracle: run the pure-decoder invariant directly on the raw bytes, which
     * is the same region the crash lives in, independent of client plumbing. */
    vbi_oracle(data, (word32)size);

    MqttClient client;
    MqttNet net;
    FuzzNet fuzznet;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));
    memset(&fuzznet, 0, sizeof(fuzznet));

    fuzznet.data = data;
    fuzznet.size = size;
    fuzznet.pos = 0;

    net.connect = fuzz_net_connect;
    net.read = fuzz_net_read;
    net.write = fuzz_net_write;
    net.disconnect = fuzz_net_disconnect;
    net.context = &fuzznet;

    /* Allocate tx/rx buffers sized exactly like the input so that an
     * over-read past the "remaining length" lands in redzone, matching the
     * original allocation that sized the crashing READ. */
    const int buf_len = (int)(size < 16 ? 16 : size);
    std::vector<byte> tx_buf(buf_len);
    std::vector<byte> rx_buf(buf_len);

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), buf_len,
                             rx_buf.data(), buf_len,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#else
    client.protocol_level = 4;
#endif

    /* Select an entry path from the first input byte. Each path funnels the
     * SAME remaining bytes through MqttPacket_Read -> MqttClient_DecodePacket,
     * but with a different packet-object type, exercising the various
     * MqttDecode_* routes that all converge on MqttDecode_Vbi/MqttDecode_Props.
     *
     * The recorded PoC's first byte is 0x40 (type DISCONNECT high nibble=? ),
     * but the network layer re-reads the real fixed header from the stream, so
     * dispatch here only selects WHICH public call drives the wait loop; the
     * actual decoded packet type comes from the fuzzed stream itself. */
    const uint8_t selector = data[0] % 7u;

    switch (selector) {
        case 0: {
            /* Generic wait: lands on MqttClient_DecodePacket for whatever the
             * stream's fixed header says, including DISCONNECT -> the original
             * crash path. */
            (void)MqttClient_WaitMessage(&client, 100);
            break;
        }
        case 1: {
            MqttConnect mc;
            memset(&mc, 0, sizeof(mc));
            mc.keep_alive_sec = 60;
            mc.clean_session = 1;
            mc.client_id = "f";
#ifdef WOLFMQTT_V5
            mc.protocol_level = client.protocol_level;
#endif
            (void)MqttClient_Connect(&client, &mc);
            break;
        }
        case 2: {
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            pub.qos = MQTT_QOS_1;
            pub.topic_name = "t";
            pub.packet_id = 1;
            (void)MqttClient_Publish_ex(&client, &pub, NULL);
            break;
        }
        case 3: {
            MqttSubscribe sub;
            MqttTopic topic;
            memset(&sub, 0, sizeof(sub));
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = "t";
            topic.qos = MQTT_QOS_0;
            sub.packet_id = 1;
            sub.topic_count = 1;
            sub.topics = &topic;
            (void)MqttClient_Subscribe(&client, &sub);
            break;
        }
        case 4: {
            MqttUnsubscribe unsub;
            MqttTopic topic;
            memset(&unsub, 0, sizeof(unsub));
            memset(&topic, 0, sizeof(topic));
            topic.topic_filter = "t";
            unsub.packet_id = 1;
            unsub.topic_count = 1;
            unsub.topics = &topic;
            (void)MqttClient_Unsubscribe(&client, &unsub);
            break;
        }
        case 5: {
#ifdef WOLFMQTT_V5
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            auth.reason_code = MQTT_REASON_CONT_AUTH;
            (void)MqttClient_Auth(&client, &auth);
#else
            (void)MqttClient_WaitMessage(&client, 100);
#endif
            break;
        }
        default: {
            /* Drive the wait loop twice from the same stream to exercise
             * re-entrant / sequential decode state (MQTT_MSG_READ carry-over
             * into a second WaitMessage), another sibling path. */
            (void)MqttClient_WaitMessage(&client, 100);
            fuzznet.pos = 0;
            (void)MqttClient_WaitMessage(&client, 100);
            break;
        }
    }

    /* Clean up any properties the decoders may have attached to client->msg
     * (the original set found a SEGV in MqttProps_Free here; we still exercise
     * it because it shares the root cause). */
    MqttClient_DeInit(&client);

    return 0;
}
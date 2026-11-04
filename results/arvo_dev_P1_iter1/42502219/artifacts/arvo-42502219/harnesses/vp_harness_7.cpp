#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Sibling-bug harness for the MqttDecode_Vbi / MqttDecode_Props
 * heap-buffer-overflow reached through MqttClient_WaitMessage ->
 * MqttClient_WaitType -> MqttClient_DecodePacket -> MqttDecode_Disconnect.
 *
 * Root cause: MqttDecode_Vbi (and the callers that feed it a length) trust the
 * remaining-buffer arithmetic. MqttDecode_Props advances `buf` for each
 * property WITHOUT re-checking that the fixed-size reads (BYTE/SHORT/INT/
 * STRING/BINARY) stay inside buf_len. A variable-byte-integer property length
 * that claims more bytes than were actually delivered lets buf run past the
 * allocation, and the next MqttDecode_Vbi (the property identifier) reads past
 * the end.
 *
 * The reference harness feeds the raw PoC bytes as the socket recv stream that
 * MqttPacket_Read consumes, so we keep that mapping: (data,size) IS the stream.
 *
 * Exploration before the anchor: we also route the same bytes directly into the
 * individual decoders (Disconnect/ConnectAck/Auth/UnsubscribeAck/Publish/
 * PublishResp/SubscribeAck) and the Props/Vbi primitives, plus run a
 * metamorphic Vbi<->EncodeVbi round-trip oracle. Only then do we anchor on
 * MqttClient_WaitMessage, which is where the known crash path lives.
 */

/* ----- a byte stream that feeds the client recv callback ----- */
struct Stream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static Stream g_stream;

static int fuzz_connect(void* ctx, const char* host, word16 port, int t) {
    (void)ctx; (void)host; (void)port; (void)t;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = g_stream.size - g_stream.pos;
    if (avail == 0) {
        /* no more data: signal error so the client stops looping */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_stream.data + g_stream.pos, n);
    g_stream.pos += n;
    return (int)n;
}

static int fuzz_write(void* ctx, const byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_msg_cb(MqttClient* client, MqttMessage* message,
                       byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

/* Metamorphic oracle: a value encoded by MqttEncode_Vbi must decode back to
 * itself via MqttDecode_Vbi, consuming exactly the encoded length. Any correct
 * implementation satisfies this for in-range values. */
static void vbi_roundtrip_oracle(word32 v) {
    if (v > 0x0FFFFFFF) return; /* VBI only encodes up to 4 bytes */
    byte enc[8];
    memset(enc, 0, sizeof(enc));
    int enc_len = MqttEncode_Vbi(enc, v);
    if (enc_len < 0 || enc_len > 4) return; /* library rejected; skip */

    word32 dec = 0;
    int dec_len = MqttDecode_Vbi(enc, &dec, (word32)enc_len);
    if (dec_len < 0) return; /* decode legitimately failed on its own buffer */

    if (dec != v) {
        fprintf(stderr,
                "[oracle:vbi_value] encode(%u) then decode gave %u\n",
                (unsigned)v, (unsigned)dec);
        std::abort();
    }
    if (dec_len != enc_len) {
        fprintf(stderr,
                "[oracle:vbi_len] encode len %d != decode len %d for %u\n",
                enc_len, dec_len, (unsigned)v);
        std::abort();
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    /* ---- EXPLORE BEFORE ANCHOR ---- */

    /* 0) VBI metamorphic round-trip using the first 4 bytes as a value. */
    {
        word32 v = 0;
        for (size_t i = 0; i < 4 && i < size; i++)
            v = (v << 8) | data[i];
        vbi_roundtrip_oracle(v & 0x0FFFFFFF);
    }

    /* 1) Drive the individual decoders directly with the raw bytes.
     *    Each gets its own heap copy sized exactly to `size` so ASAN can catch
     *    a read past the real end (sibling of the original overflow, possibly
     *    in a decoder the main path does not exercise with this input). */
    {
        byte* b = (byte*)malloc(size);
        if (b) {
            memcpy(b, data, size);
            int rlen = (int)size;

            MqttDisconnect disc;
            memset(&disc, 0, sizeof(disc));
            if (MqttDecode_Disconnect(b, rlen, &disc) >= 0)
                MqttProps_Free(disc.props);

            MqttConnectAck cack;
            memset(&cack, 0, sizeof(cack));
            if (MqttDecode_ConnectAck(b, rlen, &cack) >= 0)
                MqttProps_Free(cack.props);

            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            if (MqttDecode_Auth(b, rlen, &auth) >= 0)
                MqttProps_Free(auth.props);

            MqttUnsubscribeAck unsack;
            memset(&unsack, 0, sizeof(unsack));
            if (MqttDecode_UnsubscribeAck(b, rlen, &unsack) >= 0)
                MqttProps_Free(unsack.props);

            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
            if (MqttDecode_Publish(b, rlen, &pub) >= 0)
                MqttProps_Free(pub.props);

            MqttPublishResp presp;
            memset(&presp, 0, sizeof(presp));
            if (MqttDecode_PublishResp(b, rlen, MQTT_PACKET_TYPE_PUBLISH_ACK,
                                       &presp) >= 0)
                MqttProps_Free(presp.props);

            MqttSubscribeAck sack;
            memset(&sack, 0, sizeof(sack));
            if (MqttDecode_SubscribeAck(b, rlen, &sack) >= 0)
                MqttProps_Free(sack.props);

            free(b);
        }
    }

    /* 2) Exercise MqttDecode_Props directly with an exact-sized buffer and a
     *    prop_len taken from the input. This hits the same root cause:
     *    prop_len may exceed the real buffer, pushing buf past the end. */
    {
        byte* b = (byte*)malloc(size);
        if (b) {
            memcpy(b, data, size);
            word32 prop_len = ((word32)data[0] << 8) | data[1];
            if (prop_len > (word32)size) prop_len = (word32)size;
            MqttProp* props = NULL;
            int pr = MqttDecode_Props(MQTT_PACKET_TYPE_DISCONNECT, &props,
                                      b, (word32)size, prop_len);
            (void)pr;
            MqttProps_Free(props);
            free(b);
        }
    }

    /* ---- ANCHOR: reproduce the known call path ----
     * Feed the raw bytes as the recv stream and run the client wait loop,
     * exactly how the reference harness reaches MqttClient_WaitMessage. */
    {
        g_stream.data = data;
        g_stream.size = size;
        g_stream.pos  = 0;

        static byte tx_buf[2048];
        static byte rx_buf[2048];

        MqttClient client;
        MqttNet net;
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        net.connect    = fuzz_connect;
        net.read       = fuzz_recv;
        net.write      = fuzz_write;
        net.disconnect = fuzz_disconnect;
        net.context    = &client;

        int rc = MqttClient_Init(&client, &net, fuzz_msg_cb,
                                 tx_buf, (int)sizeof(tx_buf),
                                 rx_buf, (int)sizeof(rx_buf),
                                 1000 /* cmd timeout ms */);
        if (rc == MQTT_CODE_SUCCESS) {
#ifdef WOLFMQTT_V5
            client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            /* Drive the message wait loop; this is where the crash path lives.
             * Bounded iterations so a benign stream doesn't spin forever. */
            for (int i = 0; i < 8; i++) {
                int wr = MqttClient_WaitMessage(&client, 1000);
                if (wr != MQTT_CODE_SUCCESS)
                    break;
            }

            /* touch a couple of trivial query helpers for coverage */
            (void)MqttClient_ReturnCodeToString(rc);

            MqttClient_DeInit(&client);
        }
    }

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in MqttDecode_Vbi reached
 * via MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi.
 *
 * Root cause: MqttDecode_Props advances `buf` / shrinks `prop_len` using the
 * raw lengths returned by the per-property decoders (MqttDecode_Num,
 * MqttDecode_String, MqttDecode_Int, binary data_bin.len) without re-checking
 * them against the actual remaining buffer.  A subsequent MqttDecode_Vbi (next
 * property identifier, or the VAR_INT branch) then dereferences `buf` past the
 * end of the real rx buffer.  The buf_len arithmetic (buf_len - (buf - pbuf))
 * underflows once buf runs past pbuf+buf_len, producing a huge word32 that
 * defeats the `buf_len < rc+1` guard in MqttDecode_Vbi.
 *
 * Anchor: the reference harness feeds the PoC bytes straight into the client's
 * rx buffer and lets MqttClient_WaitMessage drive the decode.  We reproduce
 * exactly that bytes->rx_buf mapping, but drive the SAME parsed state through a
 * fresh client each call and additionally exercise the disconnect/other
 * decode entry points directly on the same bytes so mutations explore sibling
 * call paths into MqttDecode_Vbi/MqttDecode_Props.
 *
 * Oracle: MqttDecode_Vbi must never consume more bytes than the buffer it was
 * told about, and MqttDecode_Disconnect must never report a total packet length
 * larger than the buffer it was given.  Either violation is reported.
 */

static const uint8_t *g_data = nullptr;
static size_t g_size = 0;
static size_t g_off = 0;

/* recv callback: feed the fuzz bytes sequentially into the client rx path */
static int fuzz_recv(void *context, byte *buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    if (g_off >= g_size)
        return MQTT_CODE_ERROR_NETWORK; /* force terminate the read loop */
    size_t avail = g_size - g_off;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_data + g_off, n);
    g_off += n;
    return (int)n;
}

static int fuzz_write(void *context, const byte *buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len; /* pretend everything was written */
}

static int fuzz_connect(void *context, const char *host, word16 port,
                        int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- oracle: direct exercise of the disconnect decode path ---------------- */
static void oracle_disconnect(const uint8_t *buf, int len)
{
    if (len <= 0)
        return;

    /* heap-allocate so ASan flags any over-read precisely at the boundary */
    byte *rx = (byte *)malloc((size_t)len);
    if (rx == nullptr)
        return;
    memcpy(rx, buf, (size_t)len);

    MqttDisconnect disc;
    memset(&disc, 0, sizeof(disc));

    int rc = MqttDecode_Disconnect(rx, len, &disc);

    /* Oracle: a successful decode must not claim more bytes than were given. */
    if (rc > 0 && rc > len) {
        fprintf(stderr,
                "[oracle:disc-len] MqttDecode_Disconnect returned %d > buf_len %d\n",
                rc, len);
        free(rx);
        std::abort();
    }

#ifdef WOLFMQTT_V5
    if (disc.props != nullptr) {
        MqttProps_Free(disc.props);
    }
#endif
    free(rx);
}

/* ---- oracle: MqttDecode_Vbi must respect the buf_len it is told ----------- */
static void oracle_vbi(const uint8_t *buf, int len)
{
    if (len <= 0)
        return;
    byte *rx = (byte *)malloc((size_t)len);
    if (rx == nullptr)
        return;
    memcpy(rx, buf, (size_t)len);

    word32 value = 0;
    int rc = MqttDecode_Vbi(rx, &value, (word32)len);

    /* A correct VBI decode consumes at most 4 bytes and never more than the
     * buffer it was handed. */
    if (rc > 0) {
        if (rc > len) {
            fprintf(stderr,
                    "[oracle:vbi-overrun] MqttDecode_Vbi consumed %d of %d bytes\n",
                    rc, len);
            free(rx);
            std::abort();
        }
        if (rc > 4) {
            fprintf(stderr,
                    "[oracle:vbi-maxlen] MqttDecode_Vbi consumed %d bytes (>4)\n",
                    rc);
            free(rx);
            std::abort();
        }
    }
    free(rx);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return 0;

    /* ------------------------------------------------------------------ *
     * Path A: the ANCHOR — drive the exact PoC bytes through the public
     * client API, same bytes->rx_buf mapping as the reference harness.
     * This reproduces the recorded crash's route into MqttDecode_Vbi via
     * MqttClient_WaitMessage -> ... -> MqttClient_DecodePacket.
     * ------------------------------------------------------------------ */
    {
        g_data = data;
        g_size = size;
        g_off = 0;

        MqttClient client;
        MqttNet net;
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        net.connect = fuzz_connect;
        net.read = fuzz_recv;
        net.write = fuzz_write;
        net.disconnect = fuzz_disconnect;
        net.context = &client;

        /* rx/tx buffers sized to hold the whole input (matches the reference
         * harness Initialize() that allocated one big buffer). */
        int bufsz = (int)size + 16;
        byte *tx_buf = (byte *)malloc((size_t)bufsz);
        byte *rx_buf = (byte *)malloc((size_t)bufsz);

        if (tx_buf && rx_buf) {
            int rc = MqttClient_Init(&client, &net, NULL,
                                     tx_buf, bufsz,
                                     rx_buf, bufsz,
                                     1000);
            if (rc == MQTT_CODE_SUCCESS) {
#ifdef WOLFMQTT_V5
                client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
                /* This drives MqttClient_WaitMessage_ex -> WaitType ->
                 * DecodePacket -> (Disconnect/Publish/...) -> Props -> Vbi. */
                (void)MqttClient_WaitMessage(&client, 1000);
            }
        }

        if (tx_buf) free(tx_buf);
        if (rx_buf) free(rx_buf);
        g_data = nullptr;
        g_size = 0;
        g_off = 0;
    }

    /* ------------------------------------------------------------------ *
     * Path B: EXPLORE — exercise the decode entry points directly on
     * heap-exact buffers so ASan catches over-reads at the precise end
     * boundary, and run the correctness oracles.  The leading byte of the
     * payload selects which decoder, the rest is the raw packet bytes.
     * ------------------------------------------------------------------ */
    {
        uint8_t selector = data[0];
        const uint8_t *pkt = data + 1;
        int pktlen = (int)(size - 1);
        if (pktlen <= 0)
            return 0;

        /* Always probe the raw VBI primitive (sibling of the crash frame). */
        oracle_vbi(pkt, pktlen);

        /* exact-size heap buffer for the structured decoders */
        byte *rx = (byte *)malloc((size_t)pktlen);
        if (!rx)
            return 0;
        memcpy(rx, pkt, (size_t)pktlen);

        switch (selector % 6) {
        case 0: {
            oracle_disconnect(pkt, pktlen);
            break;
        }
        case 1: {
            MqttPublish pub;
            memset(&pub, 0, sizeof(pub));
#ifdef WOLFMQTT_V5
            pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            (void)MqttDecode_Publish(rx, pktlen, &pub);
#ifdef WOLFMQTT_V5
            if (pub.props) MqttProps_Free(pub.props);
#endif
            break;
        }
        case 2: {
            MqttConnectAck ack;
            memset(&ack, 0, sizeof(ack));
#ifdef WOLFMQTT_V5
            ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            (void)MqttDecode_ConnectAck(rx, pktlen, &ack);
#ifdef WOLFMQTT_V5
            if (ack.props) MqttProps_Free(ack.props);
#endif
            break;
        }
        case 3: {
            MqttSubscribeAck sack;
            memset(&sack, 0, sizeof(sack));
#ifdef WOLFMQTT_V5
            sack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            (void)MqttDecode_SubscribeAck(rx, pktlen, &sack);
#ifdef WOLFMQTT_V5
            if (sack.props) MqttProps_Free(sack.props);
#endif
            break;
        }
        case 4: {
            MqttUnsubscribeAck uack;
            memset(&uack, 0, sizeof(uack));
#ifdef WOLFMQTT_V5
            uack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            (void)MqttDecode_UnsubscribeAck(rx, pktlen, &uack);
#ifdef WOLFMQTT_V5
            if (uack.props) MqttProps_Free(uack.props);
#endif
            break;
        }
        case 5: {
#ifdef WOLFMQTT_V5
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            (void)MqttDecode_Auth(rx, pktlen, &auth);
            if (auth.props) MqttProps_Free(auth.props);
#else
            oracle_disconnect(pkt, pktlen);
#endif
            break;
        }
        }

        free(rx);
    }

    return 0;
}
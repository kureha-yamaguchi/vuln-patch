#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow originally observed at
 * MqttDecode_Vbi <- MqttDecode_Props <- MqttDecode_Disconnect <-
 * MqttClient_DecodePacket <- MqttClient_WaitType <- MqttClient_WaitMessage.
 *
 * Root cause: the decode path trusts the Variable Byte Integer / property
 * length fields and walks 'buf' forward past the end of the receive buffer
 * that MqttPacket_Read filled.  MqttDecode_Vbi only guards against the single
 * byte it is about to read relative to the length it was HANDED, but callers
 * repeatedly shrink 'buf_len' by arithmetic (buf - pbuf) that can underflow /
 * disagree with the real buffer bounds, so reads run off the end.
 *
 * To probe this along the real WaitMessage route (which no existing target
 * reaches) we stand up a genuine MqttClient with a MqttNet whose recv()
 * callback feeds it the fuzzed bytes, exactly like the reference harness's
 * mqtt_recv.  The PoC bytes-to-API mapping is preserved: (data,size) is the
 * raw wire buffer handed to the client's read path, no re-encoding.
 *
 * We then drive MqttClient_WaitMessage, which internally selects the packet
 * type from the first byte and dispatches to MqttDecode_Disconnect /
 * MqttDecode_Publish / MqttDecode_*Ack etc. -> MqttDecode_Props ->
 * MqttDecode_Vbi.  This exercises every decode sibling reachable from the
 * generic wait path, not just the disconnect one.
 */

namespace {

struct FeedCtx {
    const uint8_t* data;
    size_t size;
    size_t off;
};

/* Network callbacks -------------------------------------------------------- */

static int net_connect(void* context, const char* host, word16 port,
                       int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int net_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FeedCtx* c = static_cast<FeedCtx*>(context);
    if (c == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;
    size_t avail = (c->off < c->size) ? (c->size - c->off) : 0;
    if (avail == 0) {
        /* No more bytes: emulate a closed/blocked socket so the client stops
         * instead of spinning.  A negative return terminates the read. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, c->data + c->off, n);
    c->off += n;
    return (int)n;
}

static int net_write(void* context, const byte* buf, int buf_len,
                     int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Message callback (required by MqttClient_Init). */
static int msg_cb(MqttClient* client, MqttMessage* msg, byte msg_new,
                  byte msg_done) {
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a minimal fixed header to get anywhere interesting. */
    if (size < 2)
        return 0;
    if (size > 65536)
        return 0; /* keep runs bounded */

    FeedCtx fctx;
    fctx.data = data;
    fctx.size = size;
    fctx.off  = 0;

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect    = net_connect;
    net.read       = net_recv;
    net.write      = net_write;
    net.disconnect = net_disconnect;
    net.context    = &fctx;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    /* Receive buffer sized like the reference harness's Initialize(): a fixed
     * heap allocation that the decode path indexes into.  This is the very
     * buffer whose end the vulnerable Vbi/Props walk ran off.  Size it from
     * the input but keep it bounded so overflow reads are detectable by ASAN
     * relative to this exact allocation. */
    const int buf_sz = 256;
    std::vector<byte> tx_buf(buf_sz);
    std::vector<byte> rx_buf(buf_sz);

    int rc = MqttClient_Init(&client, &net, msg_cb,
                             tx_buf.data(), buf_sz,
                             rx_buf.data(), buf_sz,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return 0;

#ifdef WOLFMQTT_V5
    /* Ensure the v5 property-decoding path (where the crash lived) is taken. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the generic wait path.  This selects a packet type from the first
     * decoded byte and dispatches into MqttDecode_* which call MqttDecode_Props
     * -> MqttDecode_Vbi.  Loop a few times so re-entrant / multi-packet state
     * is exercised, feeding successive slices of the same input. */
    for (int i = 0; i < 4; i++) {
        rc = MqttClient_WaitMessage(&client, 100);
        if (rc < 0)
            break;
        if (fctx.off >= fctx.size)
            break;
    }

    /* ----- Oracle: direct sibling exercise of the decode entry points -----
     * MqttClient_WaitMessage decodes with packet_obj == &client->msg and only
     * selected types.  Exercise the per-type decoders directly against the same
     * raw bytes (bounded by our rx buffer) to catch siblings on other routes
     * into MqttDecode_Props/MqttDecode_Vbi.  These are real public API calls;
     * we only verify an invariant that any correct implementation must hold:
     * a successful decode must never report consuming more than the buffer it
     * was given. */
    {
        int n = (int)((size < (size_t)buf_sz) ? size : (size_t)buf_sz);
        std::vector<byte> local(rx_buf.begin(), rx_buf.begin() + buf_sz);
        memcpy(local.data(), data, (size_t)n);

        /* Disconnect path (the original crash's packet type). */
        MqttDisconnect disc;
        memset(&disc, 0, sizeof(disc));
#ifdef WOLFMQTT_V5
        disc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int r = MqttDecode_Disconnect(local.data(), n, &disc);
        if (r > n) {
            fprintf(stderr,
                "[oracle:consumed-gt-buflen] MqttDecode_Disconnect reported "
                "%d bytes consumed from a %d byte buffer\n", r, n);
            std::abort();
        }
#ifdef WOLFMQTT_V5
        if (r >= 0 && disc.props) {
            MqttProps_Free(disc.props);
        }
#endif

        /* Publish path (also routes into Props/Vbi with v5). */
        MqttPublish pub;
        memset(&pub, 0, sizeof(pub));
#ifdef WOLFMQTT_V5
        pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        r = MqttDecode_Publish(local.data(), n, &pub);
        if (r > n) {
            fprintf(stderr,
                "[oracle:consumed-gt-buflen] MqttDecode_Publish reported "
                "%d bytes consumed from a %d byte buffer\n", r, n);
            std::abort();
        }
#ifdef WOLFMQTT_V5
        if (r >= 0 && pub.props) {
            MqttProps_Free(pub.props);
        }
#endif
    }

    (void)MqttClient_DeInit(&client);
    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/*
 * Root cause under analysis: MqttDecode_Vbi / MqttDecode_Props family.
 *
 * MqttDecode_Vbi walks a variable-byte integer and only guards buf_len.
 * MqttDecode_Props, after decoding the VBI property identifier, blindly
 * advances 'buf' by the number of bytes dictated by the property data
 * type (MQTT_DATA_TYPE_BYTE reads *buf++ with no bounds check, BINARY
 * uses an attacker controlled length, STRING_PAIR reads two strings,
 * etc). The reported crash was a READ of size 1 inside MqttDecode_Vbi
 * reached via MqttDecode_Disconnect -> MqttDecode_Props -> second VBI
 * (MQTT_DATA_TYPE_VAR_INT) where (buf - pbuf) exceeds buf_len, making
 * buf_len - (buf - pbuf) underflow to a huge word32 so the length guard
 * in MqttDecode_Vbi passes and it reads past the buffer.
 *
 * The SAME root cause (buf advanced past the end, underflowed remaining
 * length, unchecked per-property reads) is reachable through *every*
 * decoder that calls MqttDecode_Props: Publish, PublishResp, ConnectAck,
 * Auth, UnsubscribeAck, Disconnect. The reference harness only ever
 * crashed on PublishResp/Disconnect via the generic WaitMessage path.
 *
 * This harness explores the OTHER packet decoders first (so new function
 * coverage is recorded before any anchor crash), then drives the anchored
 * MqttClient_WaitMessage path that reproduces the original call chain.
 *
 * It also installs an oracle: the public MqttDecode_* routines must never
 * report a consumed length larger than the buffer they were handed. A
 * decoder that "succeeds" while having walked past rx_buf_len is proof the
 * buffer-advance bug produced a wrong (over-long) parse even if ASan did
 * not happen to fault on this particular layout.
 */

static void oracle_consumed(const char* who, int rc, int rx_buf_len) {
    if (rc > 0 && rx_buf_len > 0 && rc > rx_buf_len) {
        fprintf(stderr,
            "[oracle:over-consume] %s returned %d but buffer was only %d\n",
            who, rc, rx_buf_len);
        std::abort();
    }
}

/* ---- network callbacks: feed the fuzz bytes to MqttPacket_Read ---- */

struct FeedState {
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
    FeedState* fs = static_cast<FeedState*>(context);
    if (fs == nullptr || buf_len <= 0) return MQTT_CODE_ERROR_NETWORK;
    size_t avail = (fs->pos < fs->size) ? (fs->size - fs->pos) : 0;
    if (avail == 0) {
        /* Nothing more to feed; signal a (fake) network end. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    int n = (static_cast<size_t>(buf_len) < avail) ? buf_len
                                                   : static_cast<int>(avail);
    memcpy(buf, fs->data + fs->pos, n);
    fs->pos += n;
    return n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) return 0;

    /* ---------------------------------------------------------------
     * PHASE 1 — EXPLORE: drive the per-packet decoders directly with
     * the raw fuzz bytes. These are the siblings that all funnel into
     * MqttDecode_Props -> MqttDecode_Vbi with the same unchecked
     * buffer-advance root cause, but via different entry points than
     * the anchored WaitMessage path. We make these calls FIRST so the
     * coverage is recorded before the anchor crash on the vulnerable
     * build.
     * ------------------------------------------------------------- */

    /* Work on a private, exact-sized copy so ASan can catch any read
     * one byte past the real payload (the whole point of the bug). */
    int rx_len = static_cast<int>(size);
    byte* rx = static_cast<byte*>(malloc(size));
    if (rx == nullptr) return 0;
    memcpy(rx, data, size);

    {
        MqttPublish publish;
        memset(&publish, 0, sizeof(publish));
#ifdef WOLFMQTT_V5
        publish.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_Publish(rx, rx_len, &publish);
        oracle_consumed("MqttDecode_Publish", rc, rx_len);
#ifdef WOLFMQTT_V5
        if (rc >= 0 && publish.props) MqttProps_Free(publish.props);
#endif
    }

    {
        MqttPublishResp resp;
        memset(&resp, 0, sizeof(resp));
#ifdef WOLFMQTT_V5
        resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_PublishResp(rx, rx_len,
                                        MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);
        oracle_consumed("MqttDecode_PublishResp", rc, rx_len);
#ifdef WOLFMQTT_V5
        if (rc >= 0 && resp.props) MqttProps_Free(resp.props);
#endif
    }

    {
        MqttConnectAck cack;
        memset(&cack, 0, sizeof(cack));
#ifdef WOLFMQTT_V5
        cack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_ConnectAck(rx, rx_len, &cack);
        oracle_consumed("MqttDecode_ConnectAck", rc, rx_len);
#ifdef WOLFMQTT_V5
        if (rc >= 0 && cack.props) MqttProps_Free(cack.props);
#endif
    }

#ifdef WOLFMQTT_V5
    {
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        int rc = MqttDecode_Auth(rx, rx_len, &auth);
        oracle_consumed("MqttDecode_Auth", rc, rx_len);
        if (rc >= 0 && auth.props) MqttProps_Free(auth.props);
    }
#endif

    {
        MqttUnsubscribeAck unsuback;
        memset(&unsuback, 0, sizeof(unsuback));
#ifdef WOLFMQTT_V5
        unsuback.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_UnsubscribeAck(rx, rx_len, &unsuback);
        oracle_consumed("MqttDecode_UnsubscribeAck", rc, rx_len);
#ifdef WOLFMQTT_V5
        if (rc >= 0 && unsuback.props) MqttProps_Free(unsuback.props);
#endif
    }

    {
        MqttSubscribeAck suback;
        memset(&suback, 0, sizeof(suback));
#ifdef WOLFMQTT_V5
        suback.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_SubscribeAck(rx, rx_len, &suback);
        oracle_consumed("MqttDecode_SubscribeAck", rc, rx_len);
#ifdef WOLFMQTT_V5
        if (rc >= 0 && suback.props) MqttProps_Free(suback.props);
#endif
    }

    /* The anchored decoder itself, driven directly — same call chain the
     * original PoC exercised (MqttDecode_Disconnect -> Props -> Vbi), but
     * without the client/socket plumbing in between. */
    {
        MqttDisconnect disc;
        memset(&disc, 0, sizeof(disc));
#ifdef WOLFMQTT_V5
        disc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_Disconnect(rx, rx_len, &disc);
        oracle_consumed("MqttDecode_Disconnect", rc, rx_len);
#ifdef WOLFMQTT_V5
        if (rc >= 0 && disc.props) MqttProps_Free(disc.props);
#endif
    }

    free(rx);

    /* ---------------------------------------------------------------
     * PHASE 2 — ANCHOR: reproduce the exact recorded call chain:
     *   MqttClient_WaitMessage -> WaitMessage_ex -> WaitType ->
     *   MqttClient_DecodePacket -> (decoder) -> Props -> Vbi.
     *
     * We feed the SAME fuzz bytes through the client's recv callback so
     * MqttPacket_Read assembles the packet exactly as the reference
     * harness did. This keeps the PoC a valid seed.
     * ------------------------------------------------------------- */

    static byte s_tx_buf[1024];
    byte* rx_buf = static_cast<byte*>(malloc(size + 16));
    if (rx_buf == nullptr) return 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    FeedState fs;
    fs.data = data;
    fs.size = size;
    fs.pos = 0;

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &fs;

    int irc = MqttClient_Init(&client, &net, NULL,
                              s_tx_buf, (int)sizeof(s_tx_buf),
                              rx_buf, (int)(size + 16),
                              1000 /*timeout*/);
    if (irc == MQTT_CODE_SUCCESS) {
#ifdef WOLFMQTT_V5
        client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        /* This is the anchored call: on the vulnerable build the PoC
         * bytes drive this into the known MqttDecode_Vbi overflow. */
        (void)MqttClient_WaitMessage(&client, 1000);
    }

    free(rx_buf);
    return 0;
}
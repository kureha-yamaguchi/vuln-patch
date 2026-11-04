#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* Mock transport fed directly from the fuzz bytes (same bytes-to-API
 * mapping as the reference harness: the raw data IS the server's wire
 * reply, consumed by MqttPacket_Read via the recv callback). */
namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

int mock_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mock_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzCtx* c = static_cast<FuzzCtx*>(context);
    if (c == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (c->pos >= c->size) {
        /* nothing left: signal a network error so the library unwinds
         * cleanly instead of spinning */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = c->size - c->pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, c->data + c->pos, n);
    c->pos += n;
    return (int)n;
}

int mock_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded so encode paths proceed. */
    return buf_len;
}

int mock_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need a few bytes to carve some control fields and still have a
     * wire payload. */
    if (size < 8) {
        return 0;
    }

    /* ---- carve control fields (do not clamp to "safe" values) ---- */
    const uint8_t ctl_pid_hi = data[0];
    const uint8_t ctl_pid_lo = data[1];
    const uint8_t ctl_which  = data[2]; /* select which AUTH reason / flavour */

    /* Remainder is the raw server reply wire bytes. We leave the whole
     * range to the fuzzer: byte 0 of the reply is the fixed header whose
     * high nibble is the received packet type -- this is the controlling
     * field named in the root cause. */
    const uint8_t* wire = data + 3;
    size_t wire_len = size - 3;

    /* ---- buffers large enough for the library's tx/rx scratch ---- */
    static const int BUF_SZ = 2048;
    byte* tx_buf = static_cast<byte*>(malloc(BUF_SZ));
    byte* rx_buf = static_cast<byte*>(malloc(BUF_SZ));
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, BUF_SZ);
    memset(rx_buf, 0, BUF_SZ);

    /* ---- client + net setup ---- */
    MqttClient client;
    MqttNet net;
    FuzzCtx fctx;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));
    memset(&fctx, 0, sizeof(fctx));

    fctx.data = wire;
    fctx.size = wire_len;
    fctx.pos  = 0;

    net.connect    = mock_connect;
    net.read       = mock_recv;
    net.write      = mock_write;
    net.disconnect = mock_disconnect;
    net.context    = &fctx;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, BUF_SZ, rx_buf, BUF_SZ,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Force the v5 dialect so the protocol_level / props decode branch
     * inside MqttClient_DecodePacket is live -- that is the branch whose
     * first write overflows on a type mismatch (the root cause). */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- Heap-allocate the AUTH object: the small struct the library
     *       will cast UP if a larger packet type arrives. This mirrors
     *       the PoC's heap-allocated unsubscribe->ack scaffold, but for
     *       the AUTH route (H6). ---- */
    MqttAuth* auth = static_cast<MqttAuth*>(malloc(sizeof(MqttAuth)));
    if (auth == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(auth, 0, sizeof(*auth));

#ifdef WOLFMQTT_V5
    /* Set reason code from fuzz input; AUTH expects CONTINUE_AUTHENTICATION
     * or REAUTHENTICATE. Use the controlling byte, unclamped where it does
     * not break the encode of our outbound AUTH. */
    switch (ctl_which % 2) {
        case 0: auth->reason_code = MQTT_REASON_CONT_AUTH;    break;
        default: auth->reason_code = MQTT_REASON_REAUTH;      break;
    }
    auth->protocol_level = client.protocol_level;
#endif

    /* Give the client a pending packet id so WaitType's id-match logic is
     * exercised with a fuzzer-chosen value. */
    client.packet_id_last = (word16)((ctl_pid_hi << 8) | ctl_pid_lo);

    /* ---- The anchored call: drive the AUTH exchange. MqttClient_Auth
     *       encodes an outbound AUTH, then WaitType->MqttPacket_Read pulls
     *       the fuzzer-supplied reply, and DecodePacket switches on the
     *       RECEIVED type nibble. A non-AUTH reply (SUBACK/PUBLISH/CONNACK)
     *       is cast onto this smaller MqttAuth object -> the same unchecked
     *       cast as the original crash, now on a different route. ---- */
#ifdef WOLFMQTT_V5
    rc = MqttClient_Auth(&client, auth);

    /* ---- metamorphic / consistency oracle ----
     * Peek the type nibble of the reply the library just consumed. If the
     * decode succeeded (rc >= 0) but the wire said a non-AUTH packet type,
     * then WaitType/DecodePacket accepted a packet whose struct does not
     * match the MqttAuth object it was given -- the precise invariant
     * violation at the root of this bug. No sanitizer checks this relation;
     * it catches a fix that merely suppressed the overflow symptom while
     * still accepting the mismatched type. */
    if (rc >= 0 && wire_len >= 1) {
        MqttPacketType recv_type =
            (MqttPacketType)MQTT_PACKET_TYPE_GET(wire[0]);
        if (recv_type != MQTT_PACKET_TYPE_AUTH &&
            recv_type != MQTT_PACKET_TYPE_RESERVED) {
            /* Touch the public descriptor API (a route no accepted harness
             * exercises) so the mismatch is reported with a readable name. */
            const char* td = MqttPacket_TypeDesc(recv_type);
            fprintf(stderr,
                "[oracle:auth-type-mismatch] MqttClient_Auth accepted a "
                "received packet of type %s (%d) into a MqttAuth object; "
                "wait_type was AUTH\n",
                td ? td : "?", (int)recv_type);
            std::abort();
        }
    }
#else
    (void)rc;
    (void)ctl_pid_hi; (void)ctl_pid_lo; (void)ctl_which;
#endif

    /* ---- teardown: free only what we own (auth props were decoded into
     *       the auth object; release them via the public props-free). ---- */
#ifdef WOLFMQTT_V5
    if (auth->props != NULL) {
        MqttClient_PropsFree(auth->props);
        auth->props = NULL;
    }
#endif

    free(auth);
    free(tx_buf);
    free(rx_buf);
    return 0;
}
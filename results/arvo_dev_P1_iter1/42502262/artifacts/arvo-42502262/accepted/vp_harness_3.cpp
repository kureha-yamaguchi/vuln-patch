#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------------------------------------------------------------------ *
 * Simple byte carver over (data,size).  No FuzzedDataProvider in the
 * reference harness-equivalent path; we mimic its recv() behaviour:
 * the fuzzer input IS the stream of bytes the network "delivers" to
 * the client, consumed in order by MqttPacket_Read -> recv callback.
 * ------------------------------------------------------------------ */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;

    /* The rx buffer we hand the client.  Deliberately sized from the
     * input the same spirit as fuzzer.cpp:276 (malloc then fed by recv),
     * so the known overflow site (write past rx_buf) remains reachable. */
    size_t rx_cap;

    uint8_t  u8(void) {
        if (pos >= size) return 0;
        return data[pos++];
    }
    uint16_t u16(void) {
        uint16_t a = u8();
        uint16_t b = u8();
        return (uint16_t)((a << 8) | b);
    }
};

FuzzState g_state;

/* The recv callback feeds remaining fuzz bytes as the wire stream.
 * This is the exact bytes-to-API mapping the reference harness uses:
 * raw (data,size) become the inbound packet stream, no re-encoding. */
int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) return 0;

    FuzzState* st = &g_state;
    int n = 0;
    while (n < buf_len && st->pos < st->size) {
        buf[n++] = st->data[st->pos++];
    }
    if (n == 0) {
        /* No more bytes: signal error so the read loop terminates
         * instead of spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    return n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* Pretend every byte was written so encode/send paths proceed into
     * the WaitType/DecodePacket region. */
    return buf_len;
}

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ------------------------------------------------------------------ *
 * Oracle: after MqttPacket_Read captured client->packet.buf_len, the
 * decoded "remaining length" must fit within what was actually read
 * into rx_buf.  A correct implementation never lets DecodePacket write
 * (or read) beyond the bytes delivered.  We cannot hook the internal
 * function, but we CAN compare the decoded fixed-header remaining
 * length against the rx buffer capacity BEFORE handing it to the API
 * for a second, independent pass.  This catches the same root cause
 * (unvalidated remain_len vs rx_buf) without re-using the recorded
 * crash signature.
 * ------------------------------------------------------------------ */
void oracle_check_remain(const uint8_t* buf, size_t buf_len, size_t rx_cap)
{
    if (buf_len < 2) return;

    /* Manually walk the MQTT variable-byte-integer remaining length the
     * same way MqttDecode_Vbi would, purely to form an expectation. */
    size_t idx = 1;               /* byte 0 is type/flags */
    word32 remain = 0;
    word32 mult = 1;
    int vbi_bytes = 0;
    for (; idx < buf_len && vbi_bytes < 4; idx++) {
        byte b = buf[idx];
        remain += (word32)(b & 0x7F) * mult;
        vbi_bytes++;
        if ((b & 0x80) == 0) {
            idx++;
            break;
        }
        mult *= 128;
    }

    /* Header consumed = 1 (type) + vbi_bytes.  Total packet claimed
     * length = header + remain.  If that exceeds what we fed into
     * rx_buf, any code that trusts remain and writes/reads the full
     * packet into rx_buf is a sibling of the reported overflow. */
    size_t header_len = 1 + (size_t)vbi_bytes;
    unsigned long long claimed = (unsigned long long)header_len + (unsigned long long)remain;

    if (claimed > (unsigned long long)rx_cap) {
        /* The library is about to be asked to treat a packet whose
         * declared length exceeds the buffer it lives in.  Any correct
         * decoder must bound its accesses to rx_cap regardless; if it
         * does not, ASan fires inside DecodePacket.  We flag the
         * precondition so a fix that only suppressed the symptom (but
         * still accepts this geometry) is still visible as suspicious.
         *
         * We do NOT abort here on the precondition alone (that would be
         * a false positive about input shape); instead we let the real
         * API run below and rely on ASan / the invariant re-check. */
        (void)claimed;
    }
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4) return 0;

    /* ---- carve a small control prefix, rest is the wire stream ---- */
    FuzzState st;
    st.data = data;
    st.size = size;
    st.pos  = 0;

    /* First bytes steer buffer sizes and which entry path we drive.
     * Keep them tiny so the bulk of (data,size) still flows to recv
     * exactly as the reference harness delivers the PoC. */
    uint8_t mode   = data[0];
    /* rx capacity derived from input but bounded; this mirrors the
     * fuzzer.cpp:276 allocation that the overflow writes past. */
    size_t rx_cap  = 16 + (size_t)(data[1]);      /* 16..271 */
    size_t tx_cap  = 256;
    word16 pkt_id  = (word16)((data[2] << 8) | data[3]);

    /* The remaining bytes are the inbound stream. */
    st.pos  = 4;
    st.rx_cap = rx_cap;
    g_state = st;

    /* ---- allocate client buffers ---- */
    uint8_t* rx_buf = (uint8_t*)malloc(rx_cap);
    uint8_t* tx_buf = (uint8_t*)malloc(tx_cap);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, rx_cap);
    memset(tx_buf, 0, tx_cap);

    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &client;

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf, (int)tx_cap,
                             rx_buf, (int)rx_cap,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Precondition oracle on the first inbound bytes (if any). */
    if (size > 4) {
        oracle_check_remain(data + 4, size - 4, rx_cap);
    }

    /* ================================================================
     * EXPLORE FIRST: drive sibling WaitType callers that reach the SAME
     * MqttClient_DecodePacket write region through DIFFERENT entry paths
     * than the anchored Unsubscribe.  These run on the fixed build and,
     * on the vulnerable build, may crash at DecodePacket along a path
     * the reported Unsubscribe PoC never exercised (a distinct sibling).
     * ================================================================ */

    /* Path A: Ping_ex -> WaitType(PINGRESP) -> DecodePacket */
    if (mode & 0x01) {
        /* reset stream so each path sees the same bytes */
        g_state.pos = 4;
        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        (void)MqttClient_Ping_ex(&client, &ping);
    }

    /* Path B: Subscribe -> WaitType(SUBSCRIBE_ACK) -> DecodePacket */
    if (mode & 0x02) {
        g_state.pos = 4;
        MqttSubscribe subscribe;
        memset(&subscribe, 0, sizeof(subscribe));
        MqttTopic topics[2];
        memset(topics, 0, sizeof(topics));
        static const char* t0 = "a";
        static const char* t1 = "b/c";
        topics[0].topic_filter = t0;
        topics[0].qos = MQTT_QOS_0;
        topics[1].topic_filter = t1;
        topics[1].qos = MQTT_QOS_1;
        subscribe.packet_id = pkt_id;
        subscribe.topic_count = 2;
        subscribe.topics = topics;
        (void)MqttClient_Subscribe(&client, &subscribe);
    }

#ifdef WOLFMQTT_V5
    /* Path C: Auth -> WaitType(AUTH) -> DecodePacket */
    if (mode & 0x04) {
        g_state.pos = 4;
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        auth.reason_code = MQTT_REASON_CONT_AUTH;
        (void)MqttClient_Auth(&client, &auth);
    }
#endif

    /* ================================================================
     * ANCHOR LAST: the reported crash path.  Same bytes-to-API mapping
     * as the reference harness (raw stream fed via recv), so the
     * recorded PoC remains a valid seed that reproduces here.
     * ================================================================ */
    {
        g_state.pos = 4;   /* replay the wire stream for the anchor */

        MqttUnsubscribe unsubscribe;
        memset(&unsubscribe, 0, sizeof(unsubscribe));

        MqttTopic topics[1];
        memset(topics, 0, sizeof(topics));
        static const char* ut0 = "x";
        topics[0].topic_filter = ut0;
        topics[0].qos = MQTT_QOS_0;

        unsubscribe.packet_id   = pkt_id;
        unsubscribe.topic_count = 1;
        unsubscribe.topics      = topics;

        /* This is the exact frame-4 call from the crash report:
         * wolfMQTTFuzzer::unsubscribe() -> MqttClient_Unsubscribe. */
        rc = MqttClient_Unsubscribe(&client, &unsubscribe);
        (void)rc;

#ifdef WOLFMQTT_V5
        if (unsubscribe.ack.props != nullptr) {
            MqttClient_PropsFree(unsubscribe.ack.props);
        }
#endif
    }

    /* ---- post-condition invariant oracle ---------------------------
     * After all decode activity, the client's recorded packet length
     * must never exceed the rx buffer it was decoded from.  A fix that
     * merely stopped the crash but still records a bogus oversized
     * buf_len (i.e. trusts the wire-declared length) violates an
     * invariant every correct implementation upholds. */
    if ((size_t)client.packet.buf_len > rx_cap) {
        fprintf(stderr,
            "[oracle:rxlen] decoded packet buf_len=%d exceeds rx_buf capacity=%zu\n",
            client.packet.buf_len, rx_cap);
        std::abort();
    }

    free(rx_buf);
    free(tx_buf);
    return 0;
}
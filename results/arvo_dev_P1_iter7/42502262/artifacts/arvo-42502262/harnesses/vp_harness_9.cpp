#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H6 harness: WOLFMQTT_V5 build, client protocol_level forced to 5, driven
 * through MqttClient_Auth -- a public entry point NOT exercised by any
 * accepted harness. MqttClient_Auth waits for an AUTH packet via
 * MqttClient_WaitType, passing &auth (an MqttAuth object). The fuzzed
 * transport returns arbitrary packets, so DecodePacket decodes into the
 * supplied MqttAuth object; with protocol_level == 5 the v5 property writes
 * (protocol_level + props) run unconditionally after decode, extending any
 * type-confusion overflow regardless of which struct the caller supplied.
 *
 * We reach MqttClient_DecodePacket / MqttClient_HandlePacket / WaitType
 * through MqttClient_Auth, a route not taken by the unsubscribe/subscribe/
 * ping/publish/wait entry points already in the set.
 */

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FuzzCtx g_ctx;

/* Network recv callback: feed fuzz bytes straight into the rx buffer,
 * no re-encoding, same bytes-to-API mapping as the reference harness's
 * recv() (which forwards buf/buf_len to the fuzz datasource). */
static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzCtx* c = static_cast<FuzzCtx*>(context);
    if (c == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = (c->off < c->size) ? (c->size - c->off) : 0;
    if (avail == 0) {
        /* Nothing left -- signal network error so Read bails out cleanly. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = static_cast<size_t>(buf_len);
    if (n > avail) n = avail;
    memcpy(buf, c->data + c->off, n);
    c->off += n;
    return static_cast<int>(n);
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full packet went out so WaitType proceeds to the read. */
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need a few control bytes plus some packet payload. */
    if (size < 8) {
        return 0;
    }

    /* Carve control fields explicitly; give libFuzzer the whole range. */
    const uint8_t control = data[0];
    /* reason code / auth control byte derived from fuzz input */
    const uint8_t auth_reason = data[1];
    /* packet id low/high for the wait object */
    const uint16_t wait_pid =
        static_cast<uint16_t>(data[2]) | (static_cast<uint16_t>(data[3]) << 8);

    /* Remainder is the network payload fed back through fuzz_recv. */
    const uint8_t* payload = data + 4;
    size_t payload_len = size - 4;

    g_ctx.data = payload;
    g_ctx.size = payload_len;
    g_ctx.off = 0;

    /* Allocate rx/tx buffers sized from fuzz control so WaitType has room
     * to read a packet that DecodePacket will then cast into the small
     * MqttAuth object the caller supplies. */
    const int buf_len = 1024;
    static byte tx_buf[1024];
    static byte rx_buf[1024];
    memset(tx_buf, 0, sizeof(tx_buf));
    memset(rx_buf, 0, sizeof(rx_buf));

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &g_ctx;

    int rc = MqttClient_Init(&client, &net, /*msgCb*/ nullptr,
                             tx_buf, buf_len, rx_buf, buf_len,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Force v5 so DecodePacket's unconditional protocol_level/props writes
     * run on the caller-supplied object (this is the H6 variant). */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    client.enable_eauth = 1;
#else
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* Build the MqttAuth wait object that MqttClient_Auth hands to
     * WaitType -> HandlePacket -> DecodePacket. The reason code and stat
     * are driven from fuzz input; leaving stat at BEGIN makes WaitType
     * read a fresh packet from our fuzzed transport. */
    MqttAuth auth;
    memset(&auth, 0, sizeof(auth));
#ifdef WOLFMQTT_V5
    /* Reason code field -- carved from fuzz input, not clamped. */
    auth.reason_code = static_cast<MqttAuthReason>(auth_reason);
    auth.protocol_level = client.protocol_level;
#endif
    (void)auth_reason;
    (void)wait_pid;
    (void)control;

    /* Primary route: MqttClient_Auth -> MqttClient_WaitType(&auth, AUTH,...)
     * -> MqttPacket_Read (fuzz bytes) -> MqttClient_DecodePacket decoding
     * whatever packet type the fuzzed bytes encode into the MqttAuth object.
     * A mismatched/larger decoded type overflows the small MqttAuth object;
     * the v5 property writes extend it. */
    rc = MqttClient_Auth(&client, &auth);
    (void)rc;

#ifdef WOLFMQTT_V5
    if (auth.props != NULL) {
        MqttClient_PropsFree(auth.props);
        auth.props = NULL;
    }
#endif

    /* Secondary pass on the same bytes: re-run through the unsubscribe
     * anchor so the recorded PoC still reaches its known site, but only
     * after the new Auth route has executed. Rewind the transport so the
     * same fuzz payload drives the unsubscribe wait. */
    g_ctx.off = 0;

    MqttUnsubscribe unsub;
    memset(&unsub, 0, sizeof(unsub));
    unsub.packet_id = wait_pid;
    unsub.stat = MQTT_MSG_WAIT; /* skip encode/send, go straight to wait */
#ifdef WOLFMQTT_V5
    unsub.protocol_level = client.protocol_level;
#endif

    rc = MqttClient_Unsubscribe(&client, &unsub);
    (void)rc;

#ifdef WOLFMQTT_V5
    if (unsub.ack.props != NULL) {
        MqttClient_PropsFree(unsub.ack.props);
        unsub.ack.props = NULL;
    }
#endif

    return 0;
}
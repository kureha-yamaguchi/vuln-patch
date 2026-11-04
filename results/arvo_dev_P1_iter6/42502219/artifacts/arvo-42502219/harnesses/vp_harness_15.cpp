#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

/* ------------------------------------------------------------------ */
/* A simple in-memory "network" that feeds bytes to MqttPacket_Read    */
/* through the recv callback, exactly like the reference harness does. */
/* ------------------------------------------------------------------ */

namespace {

struct FeedCtx {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

FeedCtx g_feed;

int net_connect(void* /*context*/, const char* /*host*/, word16 /*port*/,
                int /*timeout_ms*/) {
    return MQTT_CODE_SUCCESS;
}

int net_recv(void* context, byte* buf, int buf_len, int /*timeout_ms*/) {
    FeedCtx* c = static_cast<FeedCtx*>(context);
    if (c == nullptr || c->buf == nullptr) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (c->pos >= c->len) {
        /* Nothing left; signal network error so reads terminate. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    int avail = (int)(c->len - c->pos);
    int n = (buf_len < avail) ? buf_len : avail;
    if (n <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    memcpy(buf, c->buf + c->pos, (size_t)n);
    c->pos += (size_t)n;
    return n;
}

int net_write(void* /*context*/, const byte* /*buf*/, int buf_len,
              int /*timeout_ms*/) {
    /* Pretend everything was written. */
    return buf_len;
}

int net_disconnect(void* /*context*/) {
    return MQTT_CODE_SUCCESS;
}

/* Static library objects, initialised once. */
bool            g_init = false;
MqttClient      g_client;
MqttNet         g_net;
std::vector<byte> g_tx_buf;
std::vector<byte> g_rx_buf;

void EnsureInit() {
    if (g_init) {
        return;
    }

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_tx_buf.assign(4096, 0);
    g_rx_buf.assign(4096, 0);

    g_net.connect    = net_connect;
    g_net.read       = net_recv;
    g_net.write      = net_write;
    g_net.disconnect = net_disconnect;
    g_net.context    = &g_feed;

    MqttClient_Init(&g_client, &g_net, NULL,
                    g_tx_buf.data(), (int)g_tx_buf.size(),
                    g_rx_buf.data(), (int)g_rx_buf.size(),
                    1000 /* cmd_timeout_ms */);

    /* Force MQTT v5 so the property-decoding path is taken. */
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_init = true;
}

/* Reset per-input mutable client state so each run starts clean but we
 * never free buffers the library still owns. */
void ResetClientState() {
    g_client.msg.stat.read  = MQTT_MSG_BEGIN;
    g_client.msg.stat.write = MQTT_MSG_BEGIN;
    g_client.packet.stat    = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.read.pos       = 0;
    g_client.read.len       = 0;
    g_client.write.pos      = 0;
    g_client.write.len      = 0;
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
}

/* Drive a raw buffer through the public wait/decode path. */
void RunWait(const uint8_t* buf, size_t len) {
    g_feed.buf = buf;
    g_feed.len = len;
    g_feed.pos = 0;

    ResetClientState();

    /* This pulls bytes via net_recv -> MqttPacket_Read ->
     * MqttClient_DecodePacket -> MqttDecode_* -> MqttDecode_Props ->
     * MqttDecode_Vbi.  Exactly the reference harness's wait() route. */
    (void)MqttClient_WaitMessage(&g_client, 1000);
}

} /* namespace */

/* ------------------------------------------------------------------ */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    EnsureInit();

    if (size == 0) {
        return 0;
    }

    /* -------------------------------------------------------------- */
    /* EXPLORATION (H5): build an MQTT v5 AUTH (0xF0) packet from the  */
    /* fuzz bytes and drive it through the SAME public wait route.     */
    /* Scaffold: 0xF0, remaining-length VBI, reason code,             */
    /*           property-length VBI, props.  The fuzzer owns the      */
    /* reason code, property-length and property bytes so it can make  */
    /* a property length that exceeds the received packet, wrapping    */
    /* the buf_len arithmetic in MqttDecode_Props/MqttDecode_Vbi.      */
    /*                                                                 */
    /* We carve the AUTH control fields explicitly and give libFuzzer  */
    /* the full range (no clamping to "safe" values).                  */
    /* -------------------------------------------------------------- */
    {
        /* Payload after the fixed header = reason code + props bytes. */
        /* Use the whole fuzz input as the AUTH variable-header/props  */
        /* payload so mutations flow straight into the property fields.*/
        size_t payload_len = size;

        std::vector<uint8_t> pkt;
        pkt.reserve(payload_len + 8);

        pkt.push_back(0xF0); /* MQTT_PACKET_TYPE_AUTH << 4 */

        /* Remaining-length VBI.  We deliberately let the fuzzer's     */
        /* first byte perturb this so remain_len can disagree with the */
        /* number of bytes actually delivered (desync route).          */
        word32 rl = (word32)payload_len;
        /* Mix in a fuzz byte to allow an inflated remaining-length.   */
        rl ^= (word32)(data[0] & 0x7F) << 0;
        do {
            uint8_t enc = (uint8_t)(rl & 0x7F);
            rl >>= 7;
            if (rl) enc |= 0x80;
            pkt.push_back(enc);
        } while (rl);

        /* Variable header + properties come straight from fuzz bytes. */
        pkt.insert(pkt.end(), data, data + payload_len);

        RunWait(pkt.data(), pkt.size());
    }

    /* -------------------------------------------------------------- */
    /* ANCHOR: feed the raw (data,size) through the exact same route   */
    /* the reference harness uses for the recorded PoC.  The PoC's     */
    /* first byte (0x40) selects PUBACK; MqttClient_WaitMessage reads  */
    /* it via the recv callback and decodes it, reaching the crash     */
    /* site through the untouched MqttDecode_Props/MqttDecode_Vbi path.*/
    /* -------------------------------------------------------------- */
    RunWait(data, size);

    return 0;
}
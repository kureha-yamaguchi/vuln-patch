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
 * H3: MqttDecode_Publish (MQTT v5 PUBLISH) route into MqttDecode_Vbi *
 *                                                                    *
 * We stand up a real MqttClient with network callbacks whose recv    *
 * feeds the fuzz-controlled bytes as the incoming packet stream, then *
 * drive MqttClient_WaitMessage -> WaitType -> DecodePacket ->         *
 * MqttDecode_Publish -> MqttDecode_Props -> MqttDecode_Vbi.           *
 * ------------------------------------------------------------------ */

namespace {

struct FuzzNet {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int fuzz_net_connect(void* context, const char* host, word16 port,
                            int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_net_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzNet* n = static_cast<FuzzNet*>(context);
    if (n == nullptr || buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;
    if (n->pos >= n->size) {
        /* no more data; signal a network error so WaitType unwinds */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = n->size - n->pos;
    size_t want = (size_t)buf_len;
    size_t take = (want < avail) ? want : avail;
    memcpy(buf, n->data + n->pos, take);
    n->pos += take;
    return (int)take;
}

static int fuzz_net_write(void* context, const byte* buf, int buf_len,
                          int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}

static int fuzz_net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* message callback: must not retain pointers into rx_buf */
static int fuzz_msg_cb(MqttClient* client, MqttMessage* msg,
                       byte msg_new, byte msg_done) {
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a couple of header/control bytes plus room for a body. */
    if (size < 3)
        return 0;

    /* -------- carve control fields -------- */
    /* byte 0: QoS/flags bits for the PUBLISH fixed-header low nibble.
       byte 1: how many of the trailing bytes form the "body"/remaining.
       The rest is the raw PUBLISH body the fuzzer owns. */
    uint8_t flag_bits = data[0] & 0x0F; /* DUP/QoS/RETAIN selector */
    size_t body_off = 2;
    size_t body_len = size - body_off;

    /* Build a v5 PUBLISH container: fixed byte = type<<4 | flags,
       followed by a remaining-length VBI, followed by the fuzzer body.
       We deliberately let the fuzzer own topic len / packet id / props_len
       and the overlong STRING/BINARY property bytes in the body. */

    /* Fixed header type nibble: PUBLISH == 3, high nibble of byte 0. */
    const uint8_t PUBLISH_TYPE = 3;
    uint8_t first_byte = (uint8_t)((PUBLISH_TYPE << 4) | flag_bits);

    /* remaining-length VBI: encode body_len (may be up to a few KB).
       We DO NOT clamp this to match the actual bytes supplied - the
       whole point is to let remain_len diverge from what recv yields. */
    uint8_t vbi[4];
    int vbi_len = 0;
    {
        /* Let the fuzzer's byte[1] optionally inflate the declared length
           so remain_len can exceed the bytes actually present. */
        word32 declared = (word32)body_len + (word32)data[1];
        word32 x = declared;
        do {
            uint8_t enc = (uint8_t)(x & 0x7F);
            x >>= 7;
            if (x > 0) enc |= 0x80;
            vbi[vbi_len++] = enc;
            if (vbi_len >= 4) break;
        } while (x > 0);
    }

    /* Assemble the full on-wire packet. */
    std::vector<uint8_t> pkt;
    pkt.reserve(1 + vbi_len + body_len);
    pkt.push_back(first_byte);
    for (int i = 0; i < vbi_len; i++) pkt.push_back(vbi[i]);
    for (size_t i = 0; i < body_len; i++) pkt.push_back(data[body_off + i]);

    /* -------- set up the client -------- */
    static uint8_t tx_buf[2048];
    static uint8_t rx_buf[2048];

    MqttClient client;
    MqttNet net;
    FuzzNet fnet;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));
    memset(&fnet, 0, sizeof(fnet));

    fnet.data = pkt.data();
    fnet.size = pkt.size();
    fnet.pos = 0;

    net.connect = fuzz_net_connect;
    net.read = fuzz_net_recv;
    net.write = fuzz_net_write;
    net.disconnect = fuzz_net_disconnect;
    net.context = &fnet;

    if (MqttClient_Init(&client, &net, fuzz_msg_cb,
                        tx_buf, (int)sizeof(tx_buf),
                        rx_buf, (int)sizeof(rx_buf),
                        1000) != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Force protocol level 5 so the property branch is taken in
       MqttDecode_Publish -> MqttDecode_Props -> MqttDecode_Vbi. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the real public API: this walks WaitMessage -> WaitType ->
       DecodePacket -> MqttDecode_Publish, decoding our v5 PUBLISH body
       with fuzzer-controlled props_len and property lengths. */
    (void)MqttClient_WaitMessage(&client, 1000);

    /* Free any properties the decode may have allocated onto client->msg. */
#ifdef WOLFMQTT_V5
    if (client.msg.publish.props != NULL) {
        MqttProps_Free(client.msg.publish.props);
        client.msg.publish.props = NULL;
    }
#endif

    return 0;
}
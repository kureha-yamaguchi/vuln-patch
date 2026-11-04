#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* H5: drive MqttClient_WaitMessage_ex — a public WaitType entry point not
 * exercised by any accepted harness. It passes a generic MqttObject* down
 * into MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket.
 * The fuzz bytes are returned verbatim by the recv callback as the "network"
 * packet, so DecodePacket parses a fuzz-controlled fixed-header type nibble
 * and decodes the packet into whatever struct that type selects — exactly the
 * type-confusion / overflow root cause, but reached via WaitMessage_ex. */

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t off;
};

/* Transport callbacks: the "network" is just the fuzz buffer streamed out. */
static int my_connect(void* /*ctx*/, const char* /*host*/, word16 /*port*/,
                      int /*timeout_ms*/) {
    return MQTT_CODE_SUCCESS;
}

static int my_recv(void* context, byte* buf, int buf_len, int /*timeout_ms*/) {
    FuzzCtx* c = static_cast<FuzzCtx*>(context);
    if (c == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = (c->off < c->size) ? (c->size - c->off) : 0;
    if (remain == 0) {
        /* Nothing left; signal error so the library stops cleanly. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, c->data + c->off, n);
    c->off += n;
    return (int)n;
}

static int my_write(void* /*context*/, const byte* /*buf*/, int buf_len,
                    int /*timeout_ms*/) {
    /* Pretend everything sent fine. */
    return buf_len;
}

static int my_disconnect(void* /*context*/) {
    return MQTT_CODE_SUCCESS;
}

/* MsgCb for publish payload delivery — do nothing. */
static int my_msg_cb(MqttClient* /*client*/, MqttMessage* /*msg*/,
                     byte /*msg_new*/, byte /*msg_done*/) {
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a couple of bytes for a minimal MQTT fixed header. */
    if (size < 2) {
        return 0;
    }

    /* Per-input buffers. Keep them heap-allocated so ASAN can see object
     * boundaries precisely (mirrors the PoC allocation pattern). */
    const int TXBUF = 1024;
    const int RXBUF = 1024;

    byte* tx_buf = static_cast<byte*>(malloc(TXBUF));
    byte* rx_buf = static_cast<byte*>(malloc(RXBUF));
    MqttClient* client = static_cast<MqttClient*>(malloc(sizeof(MqttClient)));
    MqttNet* net = static_cast<MqttNet*>(malloc(sizeof(MqttNet)));

    if (!tx_buf || !rx_buf || !client || !net) {
        free(tx_buf);
        free(rx_buf);
        free(client);
        free(net);
        return 0;
    }

    FuzzCtx ctx;
    ctx.data = data;
    ctx.size = size;
    ctx.off = 0;

    memset(client, 0, sizeof(MqttClient));
    memset(net, 0, sizeof(MqttNet));
    memset(tx_buf, 0, TXBUF);
    memset(rx_buf, 0, RXBUF);

    net->connect = my_connect;
    net->read = my_recv;
    net->write = my_write;
    net->disconnect = my_disconnect;
    net->context = &ctx;

    int rc = MqttClient_Init(client, net, my_msg_cb,
                             tx_buf, TXBUF,
                             rx_buf, RXBUF,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        free(client);
        free(net);
        return 0;
    }

    /* Carve a protocol level choice from the first byte without clamping the
     * meaningful header/type bytes: we must NOT consume the recv stream here,
     * so pick from a byte the recv callback will still serve. Instead set it
     * from the input length parity to keep recv stream fully fuzz-owned. */
#ifdef WOLFMQTT_V5
    client->protocol_level = (size & 1) ? 5 : 4;
#endif

    /* H5 route: WaitMessage_ex supplies a generic MqttObject the library will
     * reinterpret per the decoded packet type. The recv callback feeds the
     * fuzz bytes directly as the inbound packet — so the fixed-header type
     * nibble, packet id and body are all fuzz-controlled, exactly the knobs
     * named in the root cause. Heap-allocate the MqttObject so any write past
     * the matched sub-struct is visible to ASAN. */
    MqttObject* msg = static_cast<MqttObject*>(malloc(sizeof(MqttObject)));
    if (msg) {
        memset(msg, 0, sizeof(MqttObject));

        /* The object starts in BEGIN state; WaitType will drive it through
         * WAIT/READ, calling MqttPacket_Read (our recv) then DecodePacket /
         * HandlePacket with this object as packet_obj. */
        rc = MqttClient_WaitMessage_ex(client, msg, 1000);
        (void)rc;

#ifdef WOLFMQTT_V5
        /* If the library attached any v5 properties to a sub-union, release
         * them through the public API so we do not leak (only touch what the
         * library owns via the public free). */
        if (msg->publish.props != NULL) {
            MqttClient_PropsFree(msg->publish.props);
        }
#endif
        free(msg);
    }

    free(tx_buf);
    free(rx_buf);
    free(client);
    free(net);
    return 0;
}
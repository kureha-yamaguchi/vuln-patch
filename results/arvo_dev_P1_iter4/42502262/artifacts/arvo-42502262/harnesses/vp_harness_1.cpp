#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H2: drive MqttClient_HandlePacket's PUBLISH branch (-> MqttDecode_Publish)
 * through the public API MqttClient_WaitMessage, with a mock transport that
 * feeds the fuzzer bytes straight into client->rx_buf.
 *
 * Root cause: MqttClient_DecodePacket / MqttDecode_Publish trust the
 * remaining-length and topic-length fields in the packet header, and assume the
 * receive buffer is large enough. By deliberately giving the client a SMALL
 * rx_buf while letting the fuzzer own the remaining-length varint, the topic
 * length and the QoS flags (QoS>0 drives the publish-response encode path too),
 * we expose the same unchecked-length write that the PoC hit via Unsubscribe.
 *
 * We keep the PoC's bytes-to-API mapping: the fuzz bytes become the bytes the
 * transport delivers as the MQTT packet, with only the fixed-header TYPE nibble
 * forced to PUBLISH so the fuzzer starts inside the right dialect.
 */

/* Small rx/tx buffers on purpose: the whole point of this root cause is that
 * the declared packet length can exceed the actual allocation. */
#define RX_BUF_SZ   64
#define TX_BUF_SZ   256

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t         size;
    size_t         off;
};

int mqtt_connect_cb(void* context, const char* host, word16 port,
                    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

/* Feed the fuzz bytes to the client as if arriving off the wire. */
int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzCtx* c = static_cast<FuzzCtx*>(context);
    if (c == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (c->off >= c->size) {
        /* No more data; signal network error so the state machine unwinds. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = c->size - c->off;
    int n = (size_t)buf_len <= remain ? buf_len : (int)remain;
    memcpy(buf, c->data + c->off, (size_t)n);
    c->off += (size_t)n;
    return n;
}

int mqtt_write_cb(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded. */
    return buf_len;
}

int mqtt_disconnect_cb(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least a couple of bytes to form a fixed header. */
    if (size < 2) {
        return 0;
    }

    /* Build the packet that the transport will deliver.
     *
     * Keep the PoC's mapping: the fuzz bytes ARE the packet bytes. We only
     * splice in the fixed-header packet-type nibble so the HandlePacket PUBLISH
     * branch is taken; the fuzzer still owns every length / QoS field. */
    size_t pkt_len = size;
    uint8_t* pkt = static_cast<uint8_t*>(malloc(pkt_len));
    if (pkt == nullptr) {
        return 0;
    }
    memcpy(pkt, data, pkt_len);

    /* Force PUBLISH (0x3) type nibble, but let the fuzzer keep the low nibble
     * flags (DUP / QoS / RETAIN) so QoS>0 publish-response paths get exercised
     * too. */
    pkt[0] = (uint8_t)(0x30 | (pkt[0] & 0x0F));

    /* --- Set up the client with deliberately small buffers --- */
    MqttClient client;
    MqttNet    net;
    FuzzCtx    ctx;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    ctx.data = pkt;
    ctx.size = pkt_len;
    ctx.off  = 0;

    net.connect    = mqtt_connect_cb;
    net.read       = mqtt_recv_cb;
    net.write      = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context    = &ctx;

    static uint8_t tx_buf[TX_BUF_SZ];
    static uint8_t rx_buf[RX_BUF_SZ];
    memset(tx_buf, 0, sizeof(tx_buf));
    memset(rx_buf, 0, sizeof(rx_buf));

    int rc = MqttClient_Init(&client, &net,
                             /* msg_cb */ NULL,
                             tx_buf, (int)sizeof(tx_buf),
                             rx_buf, (int)sizeof(rx_buf),
                             /* cmd_timeout_ms */ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(pkt);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Exercise the V5 property-decode paths as well. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the PUBLISH decode funnel via the public WaitMessage entry.
     * MqttClient_WaitMessage -> MqttClient_WaitType -> MqttPacket_Read
     *   (fills rx_buf from our mock recv) -> MqttClient_DecodePacket
     *   -> (PUBLISH) MqttClient_HandlePacket -> MqttDecode_Publish.
     *
     * The remaining-length varint and topic-length fields are attacker
     * controlled and NOT clamped, so a declared length larger than RX_BUF_SZ
     * drives the same unchecked-length write class as the original crash. */
    (void)MqttClient_WaitMessage(&client, 1000);

    /* Second call: having advanced the message state machine once, re-enter so
     * READ_PAYLOAD / QoS-response re-decode paths are also exercised. */
    (void)MqttClient_WaitMessage(&client, 1000);

    free(pkt);
    return 0;
}
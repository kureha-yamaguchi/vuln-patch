#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H3: drive MqttClient_DecodePacket -> MqttDecode_PublishResp via the
 * public MqttClient_Publish_ex entry point with QoS1/QoS2.
 *
 * MqttClient_Publish_ex, after sending a PUBLISH with QoS>0, calls
 * MqttClient_WaitType waiting for PUBLISH_ACK (QoS1) or PUBLISH_REC (QoS2).
 * WaitType -> MqttPacket_Read (returns our fuzz bytes) -> DecodePacket
 * -> MqttDecode_PublishResp, which under WOLFMQTT_V5 parses a property
 * length taken straight from the packet without bounding it to the
 * allocated rx_buf. We let the fuzzer own the fixed-header remaining
 * length, packet id, reason code and property length bytes so a declared
 * length larger than rx_buf overflows the heap allocation.
 *
 * NEW ROUTE vs. accepted harnesses: uses MqttClient_Publish_ex (not called
 * by any accepted harness) and drives the PUBLISH_ACK/REC branch of
 * MqttClient_HandlePacket -> MqttDecode_PublishResp.
 */

/* ----- context holding the fuzz bytes the fake recv() hands back ----- */
struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FuzzCtx g_ctx;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

/* feed fuzz bytes to the client's receive path */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzCtx* c = static_cast<FuzzCtx*>(context);
    if (c == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (c->off >= c->size) {
        /* no more data -> emulate network error so we don't spin */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = c->size - c->off;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, c->data + c->off, n);
    c->off += n;
    return (int)n;
}

/* swallow all writes (the PUBLISH we send, acks, etc.) */
static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* sizes chosen deliberately: the rx buffer is modest so a packet that
 * declares a larger remaining/property length overflows it. */
#define RX_BUF_SZ   256
#define TX_BUF_SZ   1024

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 8) {
        return 0;
    }

    /* ------- carve control fields from the head of the input ------- */
    /* byte 0: select which pub-resp packet type to wait for (QoS)      */
    uint8_t sel = data[0] % 2;              /* 0 -> QoS1, 1 -> QoS2      */
    MqttQoS qos = (sel == 0) ? MQTT_QOS_1 : MQTT_QOS_2;

    /* byte 1: protocol level (let fuzzer flip V5 on/off)              */
    uint8_t proto = data[1];

    /* The remainder (from byte 2) is the raw packet the fake recv()
     * hands back to MqttPacket_Read. We shape only the first byte so the
     * decoder dispatches to the PUBLISH_ACK/REC branch; the fuzzer owns
     * everything after it (remaining-length varint, packet id, reason
     * code, V5 property length). */
    const uint8_t* payload = data + 2;
    size_t payload_len = size - 2;
    if (payload_len < 2) {
        return 0;
    }

    /* Build an in-memory packet buffer we fully control. */
    /* type nibble: PUBLISH_ACK for QoS1 wait, PUBLISH_REC for QoS2 wait.
     * MqttClient_Publish_ex waits for PUBLISH_ACK (QoS1) or PUBLISH_REC
     * (QoS2); match so WaitType accepts the type and keeps going into the
     * HandlePacket PUBLISH_ACK/REC branch. */
    byte want_type = (sel == 0) ? MQTT_PACKET_TYPE_PUBLISH_ACK
                                : MQTT_PACKET_TYPE_PUBLISH_REC;

    /* Assemble the on-wire packet:
     *   [0] fixed header: type nibble (fuzzer owns low flags bits)
     *   [1..] fuzzer-owned remaining-length varint + body
     * We force byte 0's high nibble to the wanted type but let the fuzzer
     * supply the low nibble (flags) and everything else. */
    static uint8_t pkt[RX_BUF_SZ * 4];
    size_t pkt_len = payload_len;
    if (pkt_len > sizeof(pkt)) pkt_len = sizeof(pkt);
    memcpy(pkt, payload, pkt_len);
    /* overwrite type nibble, keep fuzzer's flag bits */
    pkt[0] = (byte)((want_type << 4) | (pkt[0] & 0x0F));

    g_ctx.data = pkt;
    g_ctx.size = pkt_len;
    g_ctx.off = 0;

    /* ------- allocate client + buffers ------- */
    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    byte* rx_buf = (byte*)malloc(RX_BUF_SZ);
    byte* tx_buf = (byte*)malloc(TX_BUF_SZ);
    if (!rx_buf || !tx_buf) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &g_ctx;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, TX_BUF_SZ,
                             rx_buf, RX_BUF_SZ,
                             1000 /* cmd timeout */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Let the fuzzer toggle the V5 property-decode path, which is the
     * specific unbounded-length site this harness targets. */
    client.protocol_level = (proto & 1) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                        : MQTT_CONNECT_PROTOCOL_LEVEL_4;
#else
    (void)proto;
#endif

    /* ------- route in via public MqttClient_Publish_ex with QoS>0 -------
     * This encodes+sends a PUBLISH (consumed by fuzz_write), then calls
     * WaitType for the pub-resp -> DecodePacket -> MqttDecode_PublishResp,
     * the assigned H3 site. */
    MqttPublish publish;
    memset(&publish, 0, sizeof(publish));
    publish.stat = MQTT_MSG_BEGIN;
    publish.qos = qos;
    publish.retain = 0;
    publish.duplicate = 0;
    publish.topic_name = "a";
    publish.topic_name_len = 1;
    publish.packet_id = 1;
    publish.buffer = NULL;
    publish.buffer_len = 0;
    publish.total_len = 0;
#ifdef WOLFMQTT_V5
    publish.protocol_level = client.protocol_level;
#endif

    (void)MqttClient_Publish_ex(&client, &publish, NULL);

    /* never close/free what the library still owns mid-operation; we
     * fully own these buffers and the client is a stack object. */
    free(rx_buf);
    free(tx_buf);
    return 0;
}
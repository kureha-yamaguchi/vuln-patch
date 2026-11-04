#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- in-memory recv stream fed to the client via its net callbacks ---- */
namespace {

struct Stream {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

Stream g_stream;

int net_connect(void* ctx, const char* host, word16 port, int to) {
    (void)ctx; (void)host; (void)port; (void)to;
    return MQTT_CODE_SUCCESS;
}

int net_recv(void* ctx, byte* buf, int buf_len, int to) {
    (void)ctx; (void)to;
    if (buf_len <= 0) return 0;
    size_t avail = (g_stream.pos < g_stream.size) ? (g_stream.size - g_stream.pos) : 0;
    if (avail == 0) {
        /* signal an error so the client stops looping rather than blocking */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_stream.data + g_stream.pos, n);
    g_stream.pos += n;
    return (int)n;
}

int net_write(void* ctx, const byte* buf, int buf_len, int to) {
    (void)ctx; (void)buf; (void)to;
    /* pretend everything was written so encode paths succeed */
    return buf_len;
}

int net_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;

    /* ---------------------------------------------------------------
     * ROUTE A (new real work, done FIRST so it runs on the fixed build):
     * drive the UNSUBSCRIBE_ACK decoder directly, standalone, into a
     * fixed-size MqttUnsubscribeAck object with a CORRECTLY sized input
     * buffer.  This exercises MqttDecode_UnsubscribeAck along a path the
     * client-driven harnesses never take, and lets the sanitizer catch a
     * genuine read/write overflow without any hand-rolled invariant.
     *
     * We force the first byte to be an UNSUBSCRIBE_ACK fixed header so the
     * decoder takes that branch; the remainder is the fuzzer-controlled
     * remaining-length VBI + payload (return-code list), unclamped.
     * ------------------------------------------------------------- */
    {
        std::vector<byte> rx(size + 1);
        memcpy(rx.data(), data, size);
        /* fixed header type nibble -> UNSUBSCRIBE_ACK; keep fuzzer control of flags low bits */
        rx[0] = (byte)((MQTT_PACKET_TYPE_UNSUBSCRIBE_ACK << 4) | (data[0] & 0x0F));

        MqttUnsubscribeAck ack;
        memset(&ack, 0, sizeof(ack));
        try {
            /* buffer length is EXACTLY what we hold -- any OOB here is a real bug */
            (void)MqttDecode_UnsubscribeAck(rx.data(), (int)size, &ack);
        } catch (...) {
            /* library shouldn't throw (C code), but be safe */
        }
    }

    /* ---------------------------------------------------------------
     * ROUTE B (anchor): drive the exact PoC bytes-to-API mapping of the
     * reference harness's unsubscribe() path so the recorded PoC still
     * reaches MqttClient_Unsubscribe -> WaitType -> HandlePacket ->
     * DecodePacket -> MqttDecode_UnsubscribeAck via the client.
     *
     * The recv callback delivers (data,size) as the socket stream exactly
     * the way the reference harness does: no length prefix, no re-encoding.
     * ------------------------------------------------------------- */

    g_stream.data = data;
    g_stream.size = size;
    g_stream.pos  = 0;

    static const int kTxBufLen = 1024;
    static const int kRxBufLen = 1024;
    std::vector<byte> tx_buf(kTxBufLen);
    std::vector<byte> rx_buf(kRxBufLen);

    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = net_connect;
    net.read       = net_recv;
    net.write      = net_write;
    net.disconnect = net_disconnect;
    net.context    = &g_stream;

    try {
        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx_buf.data(), kTxBufLen,
                                 rx_buf.data(), kRxBufLen,
                                 1000 /* cmd_timeout_ms */);
        if (rc != MQTT_CODE_SUCCESS) {
            return 0;
        }

        /* Seed an unsubscribe object.  Put it directly into MQTT_MSG_WAIT so
         * MqttClient_Unsubscribe skips the encode/send stage and goes straight
         * to MqttClient_WaitType, pulling the fuzzed bytes off the recv stream
         * as the UNSUBSCRIBE_ACK to decode -- this is the crash-frame path. */
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        /* carve a packet id from the fuzz input (unclamped 16-bit) */
        word16 packet_id = (word16)((data[1] << 8) | data[2]);
        unsub.packet_id = packet_id;
        unsub.ack.packet_id = packet_id;
        unsub.stat = MQTT_MSG_WAIT;      /* skip send; go to WaitType */
        unsub.ack.stat = MQTT_MSG_BEGIN; /* fresh read of the ack */

        (void)MqttClient_Unsubscribe(&client, &unsub);
    } catch (...) {
        return 0;
    }

    return 0;
}
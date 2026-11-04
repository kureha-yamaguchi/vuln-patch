#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* ---- Mock transport: feed fuzz bytes into MqttPacket_Read exactly like the
 * reference harness (its mqtt_recv forwards to fuzzer->recv, which hands out
 * the raw input bytes sequentially). Keep this byte-to-API mapping identical so
 * the recorded PoC seed remains valid. ---- */

namespace {

struct RecvState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static RecvState g_recv;

static int mqtt_connect_cb(void* context, const char* host, word16 port,
                           int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_recv.pos < g_recv.size) ? (g_recv.size - g_recv.pos) : 0;
    if (avail == 0) {
        /* No more data: signal error so the client state machine terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_recv.data + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

static int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything is written so the client proceeds to wait/decode. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need a minimal amount of data to carve control bytes + payload. */
    if (size < 4) return 0;

    /* Carve a few control bytes for the AUTH/unsubscribe scaffold, then feed
     * the REMAINDER verbatim as the recv stream (keeping the PoC mapping). */
    const uint8_t ctrl0 = data[0];
    const uint8_t ctrl1 = data[1];

    /* The reference harness allocates a comparatively small rx buffer and lets
     * the fuzzer-declared remaining-length exceed it: that is the root cause.
     * Derive the rx buffer size from a control byte but never clamp the packet
     * length fields (those come straight from the fuzz stream). */
    size_t rx_size = 64 + (size_t)ctrl0;      /* small, attacker-adjacent */
    size_t tx_size = 512;

    byte* rx_buf = (byte*)malloc(rx_size);
    byte* tx_buf = (byte*)malloc(tx_size);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, rx_size);
    memset(tx_buf, 0, tx_size);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = nullptr;

    int rc = MqttClient_Init(&client, &net, nullptr,
                             tx_buf, (int)tx_size,
                             rx_buf, (int)rx_size,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    /* Make this a V5 client so the V5 property-decode paths (AUTH/ConnectAck/
     * PublishResp properties) are exercised when DecodePacket dispatches. The
     * decoders read client->protocol_level for the V5 branch. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* The recv stream is the raw remainder of the fuzz input (no re-encoding,
     * no length prefix) — same mapping the reference harness uses so the
     * recorded PoC bytes flow into MqttPacket_Read -> MqttClient_DecodePacket
     * unchanged. */
    g_recv.data = data + 2;
    g_recv.size = size - 2;
    g_recv.pos  = 0;

    /* ---- NEW ROUTE (H6): drive the V5 AUTH entry point first. ----
     * MqttClient_Auth -> MqttClient_WaitType (state MQTT_MSG_AUTH) ->
     * MqttClient_DecodePacket decodes an AUTH packet whose remaining-length /
     * property-length come straight from the fuzz stream, overflowing rx_buf
     * exactly as the crashing path does. _MqttAuth has no protocol_level
     * member and there is no MqttAuthReason enum; reason_code is a byte and the
     * V5 behaviour is controlled by client->protocol_level set above. */
    {
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        auth.stat = MQTT_MSG_AUTH;              /* enter the AUTH wait state */
        auth.reason_code = (byte)ctrl1;         /* fuzzer owns reason code */

        rc = MqttClient_Auth(&client, &auth);
        (void)rc;

#ifdef WOLFMQTT_V5
        if (auth.props != nullptr) {
            MqttClient_PropsFree(auth.props);
        }
#endif
    }

    /* ---- ANCHOR: reproduce the PoC's own route through Unsubscribe. ----
     * Reset the recv stream so the same bytes are re-fed to the Unsubscribe
     * ack wait, preserving the original byte-to-API mapping. */
    g_recv.pos = 0;

    {
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));
        /* Skip the encode/write phase and jump straight to the ack wait, so
         * the fuzz bytes reach MqttClient_DecodePacket via WaitType just like
         * the PoC. */
        unsub.stat = MQTT_MSG_WAIT;
        unsub.packet_id = (word16)((ctrl0 << 8) | ctrl1);

        rc = MqttClient_Unsubscribe(&client, &unsub);
        (void)rc;

#ifdef WOLFMQTT_V5
        if (unsub.ack.props != nullptr) {
            MqttClient_PropsFree(unsub.ack.props);
        }
#endif
    }

    free(rx_buf);
    free(tx_buf);
    return 0;
}
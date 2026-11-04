#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ----------------------------------------------------------------------
 * H5: MqttClient_WaitType funnel.
 *
 * Route: MqttClient_Ping_ex(client) -> MqttClient_WaitType (MQTT_MSG_WAIT) ->
 *        MqttPacket_Read (via mock recv feeding fuzz bytes) ->
 *        MqttClient_DecodePacket with buf_len = rc.
 *
 * WaitType sets client->packet.buf_len straight from MqttPacket_Read's return
 * and hands it to DecodePacket. If the recv returns an oversized / malformed
 * packet whose declared remaining length exceeds the allocated rx_buf, every
 * downstream decoder overflows. The packet type nibble and the varint length
 * fields are carved directly from the fuzz input so libFuzzer controls which
 * decoder branch fires.
 * ---------------------------------------------------------------------- */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t off;
};

/* Mock network callbacks ------------------------------------------------ */

static int mqtt_connect_cb(void* ctx, const char* host, word16 port,
                           int timeout_ms) {
    (void)ctx; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzState* st = static_cast<FuzzState*>(ctx);
    if (st == NULL || buf == NULL || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (st->off >= st->size) {
        /* Nothing left: report an error so the read loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = st->size - st->off;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, st->data + st->off, n);
    st->off += n;
    return (int)n;
}

static int mqtt_write_cb(void* ctx, const byte* buf, int buf_len,
                         int timeout_ms) {
    (void)ctx; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int mqtt_disconnect_cb(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a fixed header plus some payload room. */
    if (size < 4) {
        return 0;
    }

    /* Deliberately allocate a SMALL rx buffer so that an oversized declared
     * remaining-length coming through the recv callback drives DecodePacket
     * past the allocation -- the exact assumption H5 names. */
    const int rx_buf_len = 64;
    const int tx_buf_len = 256;

    byte* rx_buf = (byte*)malloc(rx_buf_len);
    byte* tx_buf = (byte*)malloc(tx_buf_len);
    if (rx_buf == NULL || tx_buf == NULL) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, rx_buf_len);
    memset(tx_buf, 0, tx_buf_len);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    /* Build the network driver around our fuzz-fed recv. */
    FuzzState st;
    st.data = data;
    st.size = size;
    st.off  = 0;

    net.connect    = mqtt_connect_cb;
    net.read       = mqtt_recv_cb;
    net.write      = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context    = &st;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, tx_buf_len,
                             rx_buf, rx_buf_len,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Let the fuzzer hit both V4 and V5 property decode paths. */
    client.protocol_level = (data[0] & 0x01) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                             : MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* H5 anchor: Ping drives WaitType -> MqttPacket_Read -> DecodePacket.
     * The recv callback streams the raw fuzz bytes (same bytes-to-API
     * mapping as the reference harness: the fuzz input IS the wire data).
     * WaitType will set client.packet.buf_len = MqttPacket_Read() and then
     * decode whatever packet type nibble the fuzzer placed at offset 0. */
    MqttPing ping;
    memset(&ping, 0, sizeof(ping));

    (void)MqttClient_Ping_ex(&client, &ping);

    /* MqttPing has no props member in this version -- nothing to free. */

    free(rx_buf);
    free(tx_buf);
    return 0;
}
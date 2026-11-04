#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

/* Mirror the reference harness's buffer sizing so the recorded PoC bytes land
 * in client->rx_buf exactly as they would for the reference target. */
#ifndef MAX_PACKET_SZ
#define MAX_PACKET_SZ 1024
#endif

namespace {

/* Mock network context: feeds fuzzer-controlled bytes into MqttPacket_Read via
 * the recv callback, exactly as the reference harness does. */
struct FuzzNet {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FuzzNet* net = static_cast<FuzzNet*>(context);
    if (net == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (net->pos >= net->size) {
        /* No more data: emulate a closed/errored socket so the read loop
         * terminates instead of spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = net->size - net->pos;
    int n = (remain < (size_t)buf_len) ? (int)remain : buf_len;
    memcpy(buf, net->data + net->pos, (size_t)n);
    net->pos += (size_t)n;
    return n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Accept everything written (encode paths, acks, etc.) */
    return buf_len;
}

int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 1) {
        return 0;
    }

    /* ---- Carve the H6 container ----------------------------------------
     * Route: MqttClient_Auth -> MqttClient_WaitType (MQTT_MSG_AUTH) ->
     *        MqttClient_DecodePacket -> MqttDecode_Auth.
     *
     * We want MqttPacket_Read to pull bytes from the recv stream and hand the
     * declared remaining-length into DecodePacket, where an attacker-controlled
     * length can exceed the rx_buf allocation (the root-cause assumption).
     *
     * We keep the reference harness's byte-to-API mapping for the PoC: the raw
     * (data, size) bytes are the recv stream, fed verbatim into client->rx_buf
     * via MqttPacket_Read.  We only splice the AUTH packet-type nibble into the
     * first byte so the fuzzer starts inside the V5 AUTH dialect (so DecodePacket
     * dispatches to MqttDecode_Auth) instead of having to rediscover it.
     *
     * The fuzzer owns the remaining-length varint, reason code and property
     * length/body that follow byte[0] — we do not clamp them.
     * ------------------------------------------------------------------- */

    /* Build the recv stream in our own buffer so we can force the AUTH type
     * nibble without re-encoding the rest of the bytes. */
    std::vector<uint8_t> stream(data, data + size);

    /* MQTT fixed-header first byte: packet type nibble in the high 4 bits.
     * AUTH is packet type 15 (0xF). Keep the low nibble (flags) from the PoC. */
    stream[0] = (uint8_t)((MQTT_PACKET_TYPE_AUTH << 4) | (stream[0] & 0x0F));

    FuzzNet net;
    net.data = stream.data();
    net.size = stream.size();
    net.pos = 0;

    /* ---- Set up a V5 client with mock transport ------------------------ */
    MqttClient client;
    MqttNet mqttnet;
    memset(&client, 0, sizeof(client));
    memset(&mqttnet, 0, sizeof(mqttnet));

    /* rx/tx buffers sized like the reference harness: small enough that an
     * oversized declared length overflows the allocation. */
    byte* tx_buf = (byte*)malloc(MAX_PACKET_SZ);
    byte* rx_buf = (byte*)malloc(MAX_PACKET_SZ);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    mqttnet.connect = fuzz_connect;
    mqttnet.read = fuzz_recv;
    mqttnet.write = fuzz_write;
    mqttnet.disconnect = fuzz_disconnect;
    mqttnet.context = &net;

    int rc = MqttClient_Init(&client, &mqttnet, nullptr,
                             tx_buf, MAX_PACKET_SZ,
                             rx_buf, MAX_PACKET_SZ,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Force the V5 protocol path so DecodePacket handles AUTH and the V5
     * property-length decode in MqttDecode_Auth is exercised. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- Drive the H6 route: MqttClient_Auth --------------------------- */
    MqttAuth auth;
    memset(&auth, 0, sizeof(auth));
    /* stat starts at MQTT_MSG_BEGIN (0 from memset); MqttClient_Auth will
     * encode+send an AUTH, then fall into MqttClient_WaitType with the
     * MQTT_MSG_AUTH-capable wait, pulling our recv stream through
     * MqttPacket_Read -> MqttClient_DecodePacket -> MqttDecode_Auth. */
#ifdef WOLFMQTT_V5
    auth.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    rc = MqttClient_Auth(&client, &auth);
    (void)rc;

#ifdef WOLFMQTT_V5
    /* Free any properties the decode may have attached, as the client owns
     * them only transiently here. */
    if (auth.props != nullptr) {
        MqttClient_PropsFree(auth.props);
    }
#endif

    /* ---- Explore around the anchor: re-drive the (now partly consumed)
     * stream through a second distinct public entry (WaitMessage) so that on
     * the FIXED build, where the AUTH overflow is gone, the harness keeps
     * running and the fuzzer explores a sibling decode path from here. ---- */
    if (net.pos < net.size) {
        MqttObject obj;
        memset(&obj, 0, sizeof(obj));
        rc = MqttClient_WaitMessage_ex(&client, &obj, 1000);
        (void)rc;
#ifdef WOLFMQTT_V5
        if (obj.publish.props != nullptr) {
            MqttClient_PropsFree(obj.publish.props);
        }
#endif
    }

    free(tx_buf);
    free(rx_buf);
    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/*
 * H2: MqttClient_Ping_ex
 *
 * Root cause: MqttClient_DecodePacket / MqttClient_HandlePacket, reached via
 * MqttClient_WaitType, assume the caller's packet_obj matches the type of the
 * packet decoded from rx_buf. MqttPing is the smallest packet object (only the
 * MqttMsgStat). When WaitType reads a non-PINGRESP packet (CONNACK / PUBLISH /
 * PUBLISH_ACK / etc.) whose type is accepted and routed into HandlePacket with
 * the MqttPing object, DecodePacket casts the small object to a much larger
 * struct (MqttConnectAck / MqttPublish / MqttPublishResp) and writes fields
 * such as protocol_level / packet_id past the end of the heap allocation.
 *
 * This harness:
 *   - sets up a MqttClient with in-memory recv/write callbacks fed by the
 *     fuzz bytes (same bytes-to-network mapping the reference harness uses:
 *     the fuzz bytes ARE the data the recv callback returns, byte for byte);
 *   - heap-allocates the MqttPing so an overflow write off the end is
 *     detectable by ASan;
 *   - drives MqttClient_Ping_ex, forcing the whole fuzz stream to be delivered
 *     as the "returned packet(s)" that WaitType decodes while waiting for a
 *     PINGRESP.
 *
 * The first byte's type nibble (byte0 >> 4) is left fully under the fuzzer's
 * control so it can explore CONNACK/PUBLISH/ACK dialects routed into the tiny
 * MqttPing object. We only splice a minimal container so the fixed-header
 * decode does not short-circuit before DecodePacket's type switch runs.
 */

namespace {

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
    FuzzNet* n = static_cast<FuzzNet*>(context);
    if (n == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (n->pos >= n->size) {
        /* No more bytes to deliver: signal network end so WaitType stops. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = n->size - n->pos;
    size_t want = (size_t)buf_len;
    size_t take = (want < avail) ? want : avail;
    memcpy(buf, n->data + n->pos, take);
    n->pos += take;
    return (int)take;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full packet went out so the send path succeeds. */
    return buf_len;
}

int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a minimal MQTT fixed header to make the decode path run. */
    if (size < 2) {
        return 0;
    }

    static bool inited = false;
    if (!inited) {
        /* MqttClient_Init does not require global library init here; the
         * reference harness performs no extra global setup. */
        inited = true;
    }

    /* Build the container the variant needs: a valid-length fixed header so
     * MqttPacket_Read / MqttDecode_FixedHeader do not bail before the type
     * switch in DecodePacket executes. We take the first byte (type/flags)
     * directly from the fuzzer so the type nibble (byte0 >> 4) is fully
     * explored: CONNACK=2, PUBLISH=3, PUBLISH_ACK=4, SUBSCRIBE_ACK=9, etc.
     *
     * We DO NOT clamp byte 0 — that is the controlling field for this bug.
     * We only ensure a sane remaining-length so the reader hands the whole
     * packet to DecodePacket. The remaining stream is spliced verbatim.
     */

    /* Copy the fuzz stream so we can shape the second byte (remaining length)
     * while leaving the type nibble and payload under fuzzer control. */
    const size_t total = size;
    uint8_t* stream = static_cast<uint8_t*>(malloc(total));
    if (stream == nullptr) {
        return 0;
    }
    memcpy(stream, data, total);

    /* Shape the remaining-length byte so a full packet is read back. Keep it
     * in single-byte VBI range (< 0x80) and bounded by what we actually have,
     * so the reader delivers a coherent packet into DecodePacket rather than
     * failing the length check. byte0 (type/flags) is untouched. */
    {
        size_t payload = total - 2;
        if (payload > 0x7F) payload = 0x7F;
        stream[1] = (uint8_t)payload;
    }

    FuzzNet net_ctx;
    net_ctx.data = stream;
    net_ctx.size = total;
    net_ctx.pos = 0;

    /* Allocate rx/tx buffers sized to the input so the full packet fits. */
    size_t rxsz = total + 16;
    if (rxsz < 256) rxsz = 256;
    byte* rx_buf = static_cast<byte*>(malloc(rxsz));
    byte* tx_buf = static_cast<byte*>(malloc(rxsz));
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(stream);
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

    MqttClient client;
    memset(&client, 0, sizeof(client));

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &net_ctx;

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf, (int)rxsz,
                             rx_buf, (int)rxsz,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(stream);
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Protocol level decides which struct fields DecodePacket writes.
     * Let the first spare byte pick v3.1.1 vs v5 so the v5 property/level
     * writes are reachable. Do not clamp away the interesting value. */
    client.protocol_level = (data[0] & 0x01) ? 5 : 4;
#endif

    /* The tiny object under type confusion: heap-allocated so any write past
     * its end is caught by the heap sanitizer. */
    MqttPing* ping = static_cast<MqttPing*>(malloc(sizeof(MqttPing)));
    if (ping == nullptr) {
        free(stream);
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(ping, 0, sizeof(MqttPing));

    /* Drive the ping -> MqttClient_WaitType(PINGRESP) path. The recv callback
     * feeds the fuzz-shaped packet back; if its type is not PINGRESP, WaitType
     * / HandlePacket may still route it into the small MqttPing object and
     * DecodePacket will cast/overflow. */
    (void)MqttClient_Ping_ex(&client, ping);

    /* Do a second pass with a fresh small object to exercise re-entrant /
     * stale-state decoding (the stream may still have bytes buffered). */
    if (net_ctx.pos < net_ctx.size) {
        MqttPing* ping2 = static_cast<MqttPing*>(malloc(sizeof(MqttPing)));
        if (ping2 != nullptr) {
            memset(ping2, 0, sizeof(MqttPing));
            (void)MqttClient_Ping_ex(&client, ping2);
            free(ping2);
        }
    }

    free(ping);
    free(stream);
    free(rx_buf);
    free(tx_buf);
    return 0;
}
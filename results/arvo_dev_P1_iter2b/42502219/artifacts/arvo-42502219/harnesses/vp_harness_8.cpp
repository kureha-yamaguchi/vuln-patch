#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Root cause under test: MqttDecode_Vbi / MqttDecode_Props read past the end
 * of the supplied buffer because the per-byte length check and the caller's
 * prop_len/buf_len bookkeeping can be inconsistent.
 *
 * The accepted harness reaches this through MqttClient_WaitMessage ->
 * MqttDecode_Disconnect. This harness opens DIFFERENT public routes into the
 * exact same MqttDecode_Vbi/MqttDecode_Props region:
 *   - MqttDecode_SubscribeAck  (reaches MqttDecode_Vbi + MqttDecode_Props)
 *   - MqttDecode_Publish       (reaches MqttDecode_Vbi + MqttDecode_Props)
 *   - MqttDecode_PublishResp   (reaches MqttDecode_Props)
 *
 * Same bytes-to-API mapping as the PoC: (data,size) is handed to the decoder
 * as the raw rx buffer, no length prefix, no re-encoding. The PoC seed remains
 * valid because its first byte selects a packet type and the rest is the
 * fixed-header + property payload those decoders walk with MqttDecode_Vbi.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    /* Need at least a minimal fixed header to let the decoders run. */
    if (size < MQTT_PACKET_HEADER_MIN_SIZE) {
        return 0;
    }

    /* Copy into a heap buffer so ASAN has tight redzones on both ends,
     * matching the "allocated buffer" nature of the original crash. The
     * decoders take a byte* and an int length. */
    const int buf_len = (int)size;
    byte *rx_buf = (byte*)malloc(size);
    if (rx_buf == NULL) {
        return 0;
    }
    memcpy(rx_buf, data, size);

    /* Route 1: SubscribeAck decode path.
     * MqttDecode_SubscribeAck -> MqttDecode_FixedHeader -> MqttDecode_Vbi
     * and (V5) MqttDecode_Props -> MqttDecode_Vbi. Different fixed-header
     * type and different prop_len source than the Disconnect path. */
    {
        MqttSubscribeAck subscribe_ack;
        memset(&subscribe_ack, 0, sizeof(subscribe_ack));
#ifdef WOLFMQTT_V5
        subscribe_ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_SubscribeAck(rx_buf, buf_len, &subscribe_ack);
#ifdef WOLFMQTT_V5
        if (rc >= 0 && subscribe_ack.props != NULL) {
            MqttProps_Free(subscribe_ack.props);
        }
#else
        (void)rc;
#endif
    }

    /* Route 2: Publish decode path.
     * MqttDecode_Publish -> MqttDecode_Vbi (remaining length / topic) and
     * (V5) MqttDecode_Props. This is a distinct innermost-frame entry: the
     * property length here is derived from the publish variable header, a
     * different bookkeeping chain than Disconnect. */
    {
        MqttPublish publish;
        memset(&publish, 0, sizeof(publish));
#ifdef WOLFMQTT_V5
        publish.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_Publish(rx_buf, buf_len, &publish);
#ifdef WOLFMQTT_V5
        if (rc >= 0 && publish.props != NULL) {
            MqttProps_Free(publish.props);
        }
#else
        (void)rc;
#endif
    }

    /* Route 3: PublishResp decode path (PUBACK/PUBREC/PUBREL/PUBCOMP).
     * MqttDecode_PublishResp -> MqttDecode_Props -> MqttDecode_Vbi. The
     * reason-code + props layout mirrors Disconnect but via a different
     * caller, so the same prop_len/buf_len inconsistency can surface here. */
    {
        /* derive a response type from the first byte so mutations explore
         * all four response packet types */
        byte resp_type = (byte)(MQTT_PACKET_TYPE_PUBLISH_ACK +
                                (data[0] & 0x03));
        MqttPublishResp publish_resp;
        memset(&publish_resp, 0, sizeof(publish_resp));
#ifdef WOLFMQTT_V5
        publish_resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_PublishResp(rx_buf, buf_len, resp_type,
                                        &publish_resp);
#ifdef WOLFMQTT_V5
        if (rc >= 0 && publish_resp.props != NULL) {
            MqttProps_Free(publish_resp.props);
        }
#else
        (void)rc;
#endif
    }

    free(rx_buf);
    return 0;
}
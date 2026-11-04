#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Root cause: MqttDecode_Props() computes the remaining buffer length as
 * (buf_len - (buf - pbuf)) and hands it to MqttDecode_Vbi(), but after
 * decoding earlier properties `buf` can advance past pbuf+buf_len (because
 * prop_len, not the real buffer bound, controls the loop). MqttDecode_Vbi
 * then dereferences *buf with a bogus (wrapped/too-large) buf_len and reads
 * out of bounds.
 *
 * The reference harness reaches this through MqttClient_WaitMessage ->
 * ... -> MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi.
 *
 * This harness opens NEW routes into the SAME MqttDecode_Props/MqttDecode_Vbi
 * region through sibling packet decoders that no accepted harness calls:
 *   MqttDecode_Publish, MqttDecode_SubscribeAck, MqttDecode_UnsubscribeAck.
 * Each of these also calls MqttDecode_Props on a raw, attacker-controlled
 * rx buffer, so the same prop-length vs buffer-length mismatch applies.
 *
 * Byte-to-API mapping is kept identical to the reference harness: the raw
 * fuzz bytes ARE the received packet buffer, passed with no prefix / no
 * re-encoding, exactly as MqttPacket_Read would hand them to the decoders.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 2) {
        return 0;
    }
    if (size > 65535) {
        size = 65535;
    }

    /* Heap-allocate the exact-size buffer so ASan has tight bounds, mirroring
     * the reference harness which allocates the rx buffer and fills it with
     * the fuzz input. No length prefix, no translation: the bytes go in raw. */
    byte *rx_buf = (byte*)malloc(size);
    if (rx_buf == NULL) {
        return 0;
    }
    memcpy(rx_buf, data, size);

    const int rx_len = (int)size;

    /* Route 1: MqttDecode_Publish -> MqttDecode_Props -> MqttDecode_Vbi.
     * This is the PUBLISH entry into the same property decoder. */
    {
        MqttPublish publish;
        memset(&publish, 0, sizeof(publish));
#ifdef WOLFMQTT_V5
        publish.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_Publish(rx_buf, rx_len, &publish);
        (void)rc;
#ifdef WOLFMQTT_V5
        if (publish.props != NULL) {
            MqttProps_Free(publish.props);
            publish.props = NULL;
        }
#endif
    }

    /* Route 2: MqttDecode_SubscribeAck -> MqttDecode_Props -> MqttDecode_Vbi */
    {
        MqttSubscribeAck subscribe_ack;
        memset(&subscribe_ack, 0, sizeof(subscribe_ack));
#ifdef WOLFMQTT_V5
        subscribe_ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_SubscribeAck(rx_buf, rx_len, &subscribe_ack);
        (void)rc;
#ifdef WOLFMQTT_V5
        if (subscribe_ack.props != NULL) {
            MqttProps_Free(subscribe_ack.props);
            subscribe_ack.props = NULL;
        }
#endif
    }

    /* Route 3: MqttDecode_UnsubscribeAck -> MqttDecode_Props -> MqttDecode_Vbi */
    {
        MqttUnsubscribeAck unsubscribe_ack;
        memset(&unsubscribe_ack, 0, sizeof(unsubscribe_ack));
#ifdef WOLFMQTT_V5
        unsubscribe_ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        int rc = MqttDecode_UnsubscribeAck(rx_buf, rx_len, &unsubscribe_ack);
        (void)rc;
#ifdef WOLFMQTT_V5
        if (unsubscribe_ack.props != NULL) {
            MqttProps_Free(unsubscribe_ack.props);
            unsubscribe_ack.props = NULL;
        }
#endif
    }

    /* Route 4: MqttDecode_PublishResp over all the pub-response packet types.
     * Another sibling entry into MqttDecode_Props/MqttDecode_Vbi. */
    {
        const byte resp_types[] = {
            MQTT_PACKET_TYPE_PUBLISH_ACK,
            MQTT_PACKET_TYPE_PUBLISH_REC,
            MQTT_PACKET_TYPE_PUBLISH_REL,
            MQTT_PACKET_TYPE_PUBLISH_COMP
        };
        for (size_t i = 0; i < sizeof(resp_types) / sizeof(resp_types[0]); i++) {
            MqttPublishResp publish_resp;
            memset(&publish_resp, 0, sizeof(publish_resp));
#ifdef WOLFMQTT_V5
            publish_resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            int rc = MqttDecode_PublishResp(rx_buf, rx_len, resp_types[i],
                                            &publish_resp);
            (void)rc;
#ifdef WOLFMQTT_V5
            if (publish_resp.props != NULL) {
                MqttProps_Free(publish_resp.props);
                publish_resp.props = NULL;
            }
#endif
        }
    }

    /* Anchor: reproduce the original route last, so on the fixed build the
     * new routes above have already been exercised. This mirrors the PoC's
     * own first byte (0x40) which selects the DISCONNECT decode path through
     * MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi. */
    {
        MqttDisconnect disc;
        memset(&disc, 0, sizeof(disc));
        int rc = MqttDecode_Disconnect(rx_buf, rx_len, &disc);
        (void)rc;
#ifdef WOLFMQTT_V5
        if (disc.props != NULL) {
            MqttProps_Free(disc.props);
            disc.props = NULL;
        }
#endif
    }

    free(rx_buf);
    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Root cause: MqttDecode_Vbi / MqttDecode_Props trust a property-length
 * (VBI) value and walk the buffer by that many bytes without a tight bound
 * check, causing a heap-buffer-overflow READ.
 *
 * The known crash reaches this through the MqttClient_* state machine
 * (WaitMessage -> WaitType -> DecodePacket -> Decode_Disconnect -> Props -> Vbi).
 *
 * This harness opens a DIFFERENT route: it feeds the fuzzed bytes straight
 * into the public packet-level MqttDecode_* entry points, several of which
 * call MqttDecode_Props/MqttDecode_Vbi directly and are not reached by any
 * existing harness (Publish, SubscribeAck, PublishResp, Auth, ConnectAck).
 * The same byte-to-buffer mapping as the reference harness is preserved:
 * (data, size) is passed verbatim as the rx buffer.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    /* Use the very first byte to select which public decode entry point to
     * drive the same bytes through. The remainder (including byte 0, kept
     * intact so the PoC's own fixed-header byte still governs the parse) is
     * passed to the decoder verbatim as the receive buffer. */
    const uint8_t selector = data[0];

    /* Copy the payload into a heap buffer sized exactly to `size` so that any
     * over-read past the declared length is caught by ASan (mirrors how the
     * reference harness hands a bounded rx_buf to the client). */
    byte *rx_buf = (byte*)malloc(size);
    if (rx_buf == NULL) {
        return 0;
    }
    memcpy(rx_buf, data, size);
    int rx_len = (int)size;

    switch (selector % 6) {
        case 0: {
            MqttDisconnect disc;
            memset(&disc, 0, sizeof(disc));
            int rc = MqttDecode_Disconnect(rx_buf, rx_len, &disc);
            if (rc >= 0 && disc.props != NULL) {
                MqttProps_Free(disc.props);
            }
            break;
        }
        case 1: {
            MqttPublish publish;
            memset(&publish, 0, sizeof(publish));
            int rc = MqttDecode_Publish(rx_buf, rx_len, &publish);
            if (rc >= 0 && publish.props != NULL) {
                MqttProps_Free(publish.props);
            }
            break;
        }
        case 2: {
            MqttSubscribeAck subscribe_ack;
            memset(&subscribe_ack, 0, sizeof(subscribe_ack));
            int rc = MqttDecode_SubscribeAck(rx_buf, rx_len, &subscribe_ack);
            if (rc >= 0 && subscribe_ack.props != NULL) {
                MqttProps_Free(subscribe_ack.props);
            }
            break;
        }
        case 3: {
            MqttPublishResp publish_resp;
            memset(&publish_resp, 0, sizeof(publish_resp));
            /* type is the raw packet type byte; derive from second byte */
            byte type = (byte)MQTT_PACKET_TYPE_PUBLISH_ACK;
            int rc = MqttDecode_PublishResp(rx_buf, rx_len, type,
                                            &publish_resp);
            if (rc >= 0 && publish_resp.props != NULL) {
                MqttProps_Free(publish_resp.props);
            }
            break;
        }
        case 4: {
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            int rc = MqttDecode_Auth(rx_buf, rx_len, &auth);
            if (rc >= 0 && auth.props != NULL) {
                MqttProps_Free(auth.props);
            }
            break;
        }
        case 5: {
            MqttConnectAck connect_ack;
            memset(&connect_ack, 0, sizeof(connect_ack));
            int rc = MqttDecode_ConnectAck(rx_buf, rx_len, &connect_ack);
            if (rc >= 0 && connect_ack.props != NULL) {
                MqttProps_Free(connect_ack.props);
            }
            break;
        }
    }

    free(rx_buf);
    return 0;
}
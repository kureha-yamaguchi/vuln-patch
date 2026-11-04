#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/*
 * Root cause under analysis:
 *   MqttDecode_Props() advances `buf` by the length returned from each
 *   sub-field decoder (BYTE/NUM/INT/STRING/BINARY/VBI) WITHOUT re-checking
 *   that `buf` still lies within [pbuf, pbuf+buf_len).  On the next loop
 *   iteration MqttDecode_Vbi() is handed (buf_len - (buf - pbuf)), which can
 *   underflow to a huge word32, so Vbi walks off the end of the rx buffer
 *   -> heap-buffer-overflow READ of size 1 at MqttDecode_Vbi.
 *
 * The recorded PoC reaches this via MQTT_PACKET_TYPE_DISCONNECT.  This harness
 * opens DIFFERENT routes into the exact same MqttDecode_Props/MqttDecode_Vbi
 * region by feeding the fuzzed bytes directly to the sibling packet decoders
 * that also call MqttDecode_Props():
 *   - MqttDecode_Publish
 *   - MqttDecode_PublishResp
 *   - MqttDecode_SubscribeAck
 *   - MqttDecode_UnsubscribeAck
 *   - MqttDecode_ConnectAck
 * none of which is the DISCONNECT path the known crash took.
 *
 * Bytes-to-API mapping preserved: the packet payload is the raw fuzz bytes
 * passed straight to the decoder's rx_buf, same as the reference harness feeds
 * raw bytes to the wire.  The first byte only selects which sibling decoder to
 * drive; its mutation lets the fuzzer sweep all routes while keeping the PoC
 * payload intact for whichever route matches.
 */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    /* Carve a selector; remainder is the packet buffer, fed raw. */
    const uint8_t selector = data[0];
    const uint8_t *payload = data + 1;
    const size_t payload_len = size - 1;

    /* Heap-allocate an exact-sized buffer so ASan can see the real end of the
     * allocation (the whole point: overflow READs past buf_len). */
    byte *rx_buf = (byte*)malloc(payload_len);
    if (rx_buf == NULL) {
        return 0;
    }
    memcpy(rx_buf, payload, payload_len);
    const int rx_len = (int)payload_len;

    /* MQTTv5 property decoding is what reaches MqttDecode_Props/MqttDecode_Vbi;
     * the fuzzer build defines WOLFMQTT_V5 so these objects carry props. */
    switch (selector % 5) {
        case 0: {
            MqttPublish publish;
            memset(&publish, 0, sizeof(publish));
        #ifdef WOLFMQTT_V5
            publish.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        #endif
            int rc = MqttDecode_Publish(rx_buf, rx_len, &publish);
            (void)rc;
        #ifdef WOLFMQTT_V5
            if (publish.props) {
                MqttProps_Free(publish.props);
            }
        #endif
            break;
        }
        case 1: {
            MqttPublishResp resp;
            memset(&resp, 0, sizeof(resp));
        #ifdef WOLFMQTT_V5
            resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        #endif
            /* Any of the PUBLISH_* ack types routes through the same decoder. */
            int rc = MqttDecode_PublishResp(rx_buf, rx_len,
                        MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);
            (void)rc;
        #ifdef WOLFMQTT_V5
            if (resp.props) {
                MqttProps_Free(resp.props);
            }
        #endif
            break;
        }
        case 2: {
            MqttSubscribeAck sack;
            memset(&sack, 0, sizeof(sack));
        #ifdef WOLFMQTT_V5
            sack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        #endif
            int rc = MqttDecode_SubscribeAck(rx_buf, rx_len, &sack);
            (void)rc;
        #ifdef WOLFMQTT_V5
            if (sack.props) {
                MqttProps_Free(sack.props);
            }
        #endif
            break;
        }
        case 3: {
            MqttUnsubscribeAck uack;
            memset(&uack, 0, sizeof(uack));
        #ifdef WOLFMQTT_V5
            uack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        #endif
            int rc = MqttDecode_UnsubscribeAck(rx_buf, rx_len, &uack);
            (void)rc;
        #ifdef WOLFMQTT_V5
            if (uack.props) {
                MqttProps_Free(uack.props);
            }
        #endif
            break;
        }
        case 4:
        default: {
            MqttConnectAck cack;
            memset(&cack, 0, sizeof(cack));
        #ifdef WOLFMQTT_V5
            cack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        #endif
            int rc = MqttDecode_ConnectAck(rx_buf, rx_len, &cack);
            (void)rc;
        #ifdef WOLFMQTT_V5
            if (cack.props) {
                MqttProps_Free(cack.props);
            }
        #endif
            break;
        }
    }

    free(rx_buf);
    return 0;
}
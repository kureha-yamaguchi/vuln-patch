#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in MqttDecode_Vbi reached
 * through MqttDecode_Disconnect -> MqttDecode_Props.
 *
 * Root cause: MqttDecode_Props trusts prop_len and keeps subtracting the
 * number of bytes consumed by sub-decoders (MqttDecode_Vbi, MqttDecode_Num,
 * MqttDecode_String, binary length, etc.) WITHOUT re-validating that the
 * remaining buffer actually holds that many bytes. The only buffer-length
 * guard lives inside MqttDecode_Vbi (buf_len < rc + 1), and for the other
 * data-type branches there is no guard at all. As soon as buf advances past
 * the end of the rx_buf, the next read (a 1-byte VBI identifier read, a
 * 2-byte MqttDecode_Num, a string length, ...) runs off the heap allocation.
 *
 * The reference harness drives the whole public MqttClient state machine via
 * MqttClient_WaitMessage, which feeds client->rx_buf (the heap allocation in
 * the crash report) into MqttClient_DecodePacket. We instead drive the exact
 * same bytes straight into the public decode entry points that sit on the
 * crash call graph, with the fuzzed buffer allocated so its tail abuts the
 * ASan redzone -- so any over-read past the declared length faults.
 *
 * We also probe SIBLING entry points that all funnel into MqttDecode_Props:
 * Disconnect, ConnectAck, UnsubscribeAck, SubscribeAck, Publish, PublishResp,
 * Auth. Same root cause, different innermost frames / call paths.
 *
 * Oracle: MqttDecode_Vbi must never claim to have consumed more bytes than
 * its buf_len argument. If it returns a non-negative length > buf_len, the
 * bounds contract every correct VBI decoder must uphold has been violated,
 * which is precisely the condition that lets MqttDecode_Props walk off the
 * buffer. We check this directly on a tight allocation.
 */

static void run_decoders(const uint8_t *data, size_t size)
{
    int len = (int)size;

    /* Allocate exactly `size` bytes so ASan places a redzone immediately
       after the final byte: any read past the declared length faults. */
    byte *buf = (byte*)malloc(size ? size : 1);
    if (buf == NULL)
        return;
    if (size)
        memcpy(buf, data, size);

    /* --- anchor: the originally-crashing path --- */
    {
        MqttDisconnect disc;
        memset(&disc, 0, sizeof(disc));
        int rc = MqttDecode_Disconnect(buf, len, &disc);
        if (rc >= 0 && disc.props != NULL) {
            MqttProps_Free(disc.props);
        }
    }

    /* --- siblings: every other entry point that reaches MqttDecode_Props /
           MqttDecode_Vbi with the same unchecked-prop_len root cause --- */
    {
        MqttConnectAck ack;
        memset(&ack, 0, sizeof(ack));
        int rc = MqttDecode_ConnectAck(buf, len, &ack);
        if (rc >= 0 && ack.props != NULL)
            MqttProps_Free(ack.props);
    }
    {
        MqttUnsubscribeAck uack;
        memset(&uack, 0, sizeof(uack));
        int rc = MqttDecode_UnsubscribeAck(buf, len, &uack);
        if (rc >= 0 && uack.props != NULL)
            MqttProps_Free(uack.props);
    }
    {
        MqttSubscribeAck sack;
        memset(&sack, 0, sizeof(sack));
        int rc = MqttDecode_SubscribeAck(buf, len, &sack);
        if (rc >= 0 && sack.props != NULL)
            MqttProps_Free(sack.props);
    }
    {
        MqttPublish pub;
        memset(&pub, 0, sizeof(pub));
        int rc = MqttDecode_Publish(buf, len, &pub);
        if (rc >= 0 && pub.props != NULL)
            MqttProps_Free(pub.props);
    }
    {
        /* PublishResp for each ack-ish type */
        const byte types[] = {
            MQTT_PACKET_TYPE_PUBLISH_ACK,
            MQTT_PACKET_TYPE_PUBLISH_REC,
            MQTT_PACKET_TYPE_PUBLISH_REL,
            MQTT_PACKET_TYPE_PUBLISH_COMP
        };
        for (size_t i = 0; i < sizeof(types)/sizeof(types[0]); i++) {
            MqttPublishResp resp;
            memset(&resp, 0, sizeof(resp));
            int rc = MqttDecode_PublishResp(buf, len, types[i], &resp);
            if (rc >= 0 && resp.props != NULL)
                MqttProps_Free(resp.props);
        }
    }
    {
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        int rc = MqttDecode_Auth(buf, len, &auth);
        if (rc >= 0 && auth.props != NULL)
            MqttProps_Free(auth.props);
    }

    free(buf);
}

/*
 * Oracle: MqttDecode_Vbi(buf, &value, buf_len) must never report consuming
 * more than buf_len bytes. A VBI is at most 4 bytes; the function also owns
 * the ONLY in-loop bounds check on the whole decode path. Probing it on a
 * tightly-sized allocation lets ASan catch any in-function over-read, and
 * the return-value relation catches the subtler case where it returns a
 * length larger than the buffer it was handed (which is what lets the
 * caller walk off the end without ASan ever firing inside Vbi itself).
 */
static void oracle_vbi(const uint8_t *data, size_t size)
{
    if (size == 0)
        return;

    /* Walk a few window sizes so the fuzzer can reach the edge cases where
       a multi-byte continuation runs right up against buf_len. */
    for (size_t w = 1; w <= size && w <= 8; w++) {
        byte *b = (byte*)malloc(w);
        if (!b)
            return;
        memcpy(b, data, w);

        word32 value = 0;
        int rc = MqttDecode_Vbi(b, &value, (word32)w);
        if (rc >= 0 && (word32)rc > (word32)w) {
            fprintf(stderr,
                "[oracle:vbi-overconsume] MqttDecode_Vbi returned %d for "
                "buf_len=%zu (claimed to consume past buffer)\n", rc, w);
            free(b);
            std::abort();
        }
        free(b);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size == 0)
        return 0;

    /* Keep the PoC's bytes-to-API mapping: the raw (data,size) buffer IS the
       received MQTT packet, passed unmodified into the decode entry points
       exactly as MqttClient_DecodePacket would pass client->rx_buf. */
    run_decoders(data, size);

    oracle_vbi(data, size);

    return 0;
}
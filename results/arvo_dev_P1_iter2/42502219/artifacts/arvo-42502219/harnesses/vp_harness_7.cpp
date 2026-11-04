#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* State object feeding raw fuzz bytes through the recv callback,
   exactly as the reference harness does (bytes -> client->rx_buf
   via MqttPacket_Read -> MqttClient_DecodePacket). */
struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int mqtt_connect(void *context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzState* st = static_cast<FuzzState*>(context);
    if (st == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (st->pos >= st->size) {
        /* no more data -> signal error so the state machine stops */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = st->size - st->pos;
    size_t want = (size_t)buf_len;
    size_t n = (want < avail) ? want : avail;
    memcpy(buf, st->data + st->pos, n);
    st->pos += n;
    return (int)n;
}

static int mqtt_write(void *context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend we wrote everything */
    return buf_len;
}

static int mqtt_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    /* Buffers for the client. rx_buf must be large enough to hold a
       packet; the allocation in the reference harness is the memory
       whose bounds the overflow in MqttDecode_Vbi reads past. */
    const int kBufSize = 1024;
    std::vector<byte> tx_buf(kBufSize, 0);
    std::vector<byte> rx_buf(kBufSize, 0);

    FuzzState st;
    st.data = data;
    st.size = size;
    st.pos  = 0;

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect    = mqtt_connect;
    net.read       = mqtt_recv;
    net.write      = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context    = &st;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), kBufSize,
                             rx_buf.data(), kBufSize,
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Property decoding (MqttDecode_Props/MqttDecode_Vbi) is only
       reached when protocol level 5 is in effect. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    client.enable_eof_recv = 1;
#endif

    /* ------------------------------------------------------------------
     * ANCHOR: drive the raw fuzz bytes through MqttClient_WaitMessage,
     * identical to the reference harness's wait() path:
     *   WaitMessage -> WaitMessage_ex -> WaitType -> DecodePacket
     *   -> MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi
     * This reproduces the recorded PoC crash on the vulnerable build.
     * ------------------------------------------------------------------ */
    rc = MqttClient_WaitMessage(&client, 1000);

    /* ------------------------------------------------------------------
     * EXPLORE: re-feed the SAME bytes directly through sibling packet
     * decoders that also call MqttDecode_Props -> MqttDecode_Vbi with
     * a prop_len that may exceed the remaining buffer. These are NEW
     * routes into the root-cause region (different innermost callers of
     * MqttDecode_Vbi), none of which the reference harness drives
     * through the raw PoC bytes.
     *
     * We run these only when the first bytes DIDN'T already reproduce
     * the Disconnect crash (i.e. they fall through here), giving the
     * fixed build a chance to explore these other entry paths.
     * ------------------------------------------------------------------ */

    /* Build a scratch copy of the fuzz bytes for the direct decoders.
       They read from the buffer and (in the binary/string property
       cases) walk buf past its end for the same reason MqttDecode_Vbi
       reads past it: an unvalidated length from the input. */
    std::vector<byte> scratch(data, data + size);
    int blen = (int)scratch.size();

#ifdef WOLFMQTT_V5
    {
        /* Route 1: MqttDecode_Auth -> Props -> Vbi */
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        int r = MqttDecode_Auth(scratch.data(), blen, &auth);
        if (r >= 0 && auth.props != NULL) {
            MqttProps_Free(auth.props);
        }
    }

    {
        /* Route 2: MqttDecode_ConnectAck -> Props -> Vbi */
        MqttConnectAck cack;
        memset(&cack, 0, sizeof(cack));
        cack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        int r = MqttDecode_ConnectAck(scratch.data(), blen, &cack);
        if (r >= 0 && cack.props != NULL) {
            MqttProps_Free(cack.props);
        }
    }

    {
        /* Route 3: MqttDecode_PublishResp -> Props -> Vbi (sibling
           packet types sharing the same resp decoder). */
        MqttPublishResp presp;
        memset(&presp, 0, sizeof(presp));
        presp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        int r = MqttDecode_PublishResp(scratch.data(), blen,
                                       MQTT_PACKET_TYPE_PUBLISH_ACK, &presp);
        if (r >= 0 && presp.props != NULL) {
            MqttProps_Free(presp.props);
        }
    }

    {
        /* Route 4: MqttDecode_Publish -> Props -> Vbi */
        MqttPublish pub;
        memset(&pub, 0, sizeof(pub));
        pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
        int r = MqttDecode_Publish(scratch.data(), blen, &pub);
        if (r >= 0 && pub.props != NULL) {
            MqttProps_Free(pub.props);
        }
    }

    {
        /* Route 5: MqttDecode_UnsubscribeAck -> Props -> Vbi */
        MqttUnsubscribeAck unsack;
        memset(&unsack, 0, sizeof(unsack));
        int r = MqttDecode_UnsubscribeAck(scratch.data(), blen, &unsack);
        if (r >= 0 && unsack.props != NULL) {
            MqttProps_Free(unsack.props);
        }
    }

    {
        /* Route 6: direct MqttDecode_Disconnect on the raw bytes
           (same innermost crash site as the PoC, but reached without
           the client state machine so later harnesses can mutate
           freely around it). */
        MqttDisconnect disc;
        memset(&disc, 0, sizeof(disc));
        int r = MqttDecode_Disconnect(scratch.data(), blen, &disc);
        if (r >= 0 && disc.props != NULL) {
            MqttProps_Free(disc.props);
        }
    }
#endif /* WOLFMQTT_V5 */

    (void)rc;
    return 0;
}
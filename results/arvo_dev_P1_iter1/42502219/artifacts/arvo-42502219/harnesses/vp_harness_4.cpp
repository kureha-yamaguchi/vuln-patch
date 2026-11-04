#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Root-cause harness for the MqttDecode_Vbi / MqttDecode_Props heap-buffer-overflow.
 *
 * Root cause: MqttDecode_Props / MqttDecode_Disconnect trust prop_len / remain_len
 * bookkeeping while walking a buffer whose remaining length is computed from a
 * subtraction (buf_len - (buf - pbuf)). When decoding advances past the true end
 * of the rx buffer (e.g. a BINARY/STRING property whose length field points past
 * the end), the subtraction underflows / the pointer walks off the allocation, and
 * MqttDecode_Vbi reads one byte past the buffer.
 *
 * Strategy:
 *  - EXPLORE first: drive the same fuzzed bytes through sibling decode entry points
 *    that also funnel into MqttDecode_Props / MqttDecode_Vbi (ConnectAck, Auth,
 *    Publish, PublishResp, UnsubscribeAck, Disconnect) as raw decoders. This touches
 *    the under-fuzzed region directly and widens coverage.
 *  - Also add a metamorphic / bounds oracle: any correct decoder must not report a
 *    consumed length larger than the buffer it was given.
 *  - THEN ANCHOR: feed (data,size) through the real client wait path, same mapping
 *    as the reference harness (bytes become the rx buffer served to MqttPacket_Read
 *    via the recv callback), reaching MqttClient_WaitMessage -> ... -> MqttDecode_Vbi.
 */

/* ------- recv/write plumbing shared with the anchored client path ------- */
namespace {

struct FuzzFeed {
    const uint8_t* data;
    size_t size;
    size_t off;
};

FuzzFeed g_feed;

int fuzz_connect(void* ctx, const char* host, word16 port, int to) {
    (void)ctx; (void)host; (void)port; (void)to;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* ctx, byte* buf, int buf_len, int to) {
    (void)ctx; (void)to;
    if (buf_len <= 0) return 0;
    size_t avail = (g_feed.off < g_feed.size) ? (g_feed.size - g_feed.off) : 0;
    if (avail == 0) {
        /* no more data: signal error so the read loop terminates */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.off, n);
    g_feed.off += n;
    return (int)n;
}

int fuzz_write(void* ctx, const byte* buf, int buf_len, int to) {
    (void)ctx; (void)buf; (void)to;
    return buf_len;
}

int fuzz_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* Bounds oracle: a correct decoder must never claim to have consumed more than
 * the buffer length it was given. */
void check_consumed(const char* who, int rc, int buf_len) {
    if (rc > buf_len) {
        fprintf(stderr,
            "[oracle:consumed-overrun] %s returned %d consumed > buf_len %d\n",
            who, rc, buf_len);
        std::abort();
    }
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) return 0;

    /* ---------------------------------------------------------------
     * PHASE 1 (EXPLORE): raw sibling decoders over a bounded copy.
     * These share the MqttDecode_Props / MqttDecode_Vbi call graph.
     * Use an exactly-sized heap buffer so ASan catches any off-by-one.
     * --------------------------------------------------------------- */
    {
        size_t blen = size;
        byte* rb = (byte*)malloc(blen);
        if (rb) {
            memcpy(rb, data, blen);

            int rc;

            {
                MqttConnectAck ack;
                memset(&ack, 0, sizeof(ack));
#ifdef WOLFMQTT_V5
                ack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
                rc = MqttDecode_ConnectAck(rb, (int)blen, &ack);
                if (rc >= 0) check_consumed("MqttDecode_ConnectAck", rc, (int)blen);
#ifdef WOLFMQTT_V5
                if (ack.props) MqttProps_Free(ack.props);
#endif
            }

            {
                MqttPublish pub;
                memset(&pub, 0, sizeof(pub));
#ifdef WOLFMQTT_V5
                pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
                rc = MqttDecode_Publish(rb, (int)blen, &pub);
                if (rc >= 0) check_consumed("MqttDecode_Publish", rc, (int)blen);
#ifdef WOLFMQTT_V5
                if (pub.props) MqttProps_Free(pub.props);
#endif
            }

            {
                MqttPublishResp resp;
                memset(&resp, 0, sizeof(resp));
#ifdef WOLFMQTT_V5
                resp.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
                rc = MqttDecode_PublishResp(rb, (int)blen,
                        MQTT_PACKET_TYPE_PUBLISH_ACK, &resp);
                if (rc >= 0) check_consumed("MqttDecode_PublishResp", rc, (int)blen);
#ifdef WOLFMQTT_V5
                if (resp.props) MqttProps_Free(resp.props);
#endif
            }

            {
                MqttUnsubscribeAck uack;
                memset(&uack, 0, sizeof(uack));
#ifdef WOLFMQTT_V5
                uack.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
                rc = MqttDecode_UnsubscribeAck(rb, (int)blen, &uack);
                if (rc >= 0) check_consumed("MqttDecode_UnsubscribeAck", rc, (int)blen);
#ifdef WOLFMQTT_V5
                if (uack.props) MqttProps_Free(uack.props);
#endif
            }

#ifdef WOLFMQTT_V5
            {
                MqttAuth auth;
                memset(&auth, 0, sizeof(auth));
                rc = MqttDecode_Auth(rb, (int)blen, &auth);
                if (rc >= 0) check_consumed("MqttDecode_Auth", rc, (int)blen);
                if (auth.props) MqttProps_Free(auth.props);
            }
#endif

            {
                /* The anchored path: Disconnect -> Props -> Vbi */
                MqttDisconnect disc;
                memset(&disc, 0, sizeof(disc));
#ifdef WOLFMQTT_V5
                disc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
                rc = MqttDecode_Disconnect(rb, (int)blen, &disc);
                if (rc >= 0) check_consumed("MqttDecode_Disconnect", rc, (int)blen);
#ifdef WOLFMQTT_V5
                if (disc.props) MqttProps_Free(disc.props);
#endif
            }

            free(rb);
        }
    }

    /* ---------------------------------------------------------------
     * PHASE 2 (ANCHOR): drive the same bytes through the public client
     * API exactly as the reference harness does: the fuzz bytes are the
     * network stream fed to MqttPacket_Read via the recv callback, and
     * MqttClient_WaitMessage decodes them -> MqttClient_DecodePacket ->
     * MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi.
     * --------------------------------------------------------------- */
    {
        MqttClient client;
        MqttNet net;
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        net.connect = fuzz_connect;
        net.read    = fuzz_recv;
        net.write   = fuzz_write;
        net.disconnect = fuzz_disconnect;
        net.context = NULL;

        const int buf_sz = 1024;
        byte* tx_buf = (byte*)malloc(buf_sz);
        byte* rx_buf = (byte*)malloc(buf_sz);
        if (!tx_buf || !rx_buf) {
            free(tx_buf); free(rx_buf);
            return 0;
        }

        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx_buf, buf_sz, rx_buf, buf_sz, 1000);
        if (rc == MQTT_CODE_SUCCESS) {
#ifdef WOLFMQTT_V5
            client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            g_feed.data = data;
            g_feed.size = size;
            g_feed.off  = 0;

            /* Anchored call: reaches the crash site on the vulnerable build. */
            (void)MqttClient_WaitMessage(&client, 1000);

            MqttClient_DeInit(&client);
        }

        free(tx_buf);
        free(rx_buf);
    }

    return 0;
}
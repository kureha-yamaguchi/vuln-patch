#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* ------------------------------------------------------------------ *
 * Root-cause harness for the MqttClient_DecodePacket heap-overflow.
 *
 * The crash writes past client->rx_buf because MqttClient_DecodePacket
 * trusts client->packet.buf_len (the value returned by MqttPacket_Read,
 * which is driven by the recv callback / attacker bytes) as the length
 * of the rx_buf allocation. If recv feeds more decodable bytes than
 * rx_buf is sized for, the decode routines (MqttDecode_Publish /
 * MqttDecode_SubscribeAck / MqttDecode_UnsubscribeAck / ...) write OOB.
 *
 * This harness takes the MOST DIRECT route into the region:
 *   LLVMFuzzerTestOneInput
 *     -> MqttClient_Unsubscribe        (anchor, matches the PoC)
 *       -> MqttClient_WaitType
 *         -> MqttPacket_Read  (recv callback drains the fuzz bytes)
 *         -> MqttClient_DecodePacket   <-- faulting frame
 *           -> MqttClient_HandlePacket
 *
 * The fuzz bytes are handed to the recv callback verbatim (same
 * bytes-to-API mapping as the reference harness, which replays raw
 * network bytes through recv), so the recorded PoC remains a valid
 * seed. Other entry points (Subscribe/Connect/Publish/WaitMessage)
 * are intentionally left for sibling harnesses.
 * ------------------------------------------------------------------ */

namespace {

struct RecvState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

RecvState g_recv;

/* Network callbacks -------------------------------------------------- */

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (g_recv.pos >= g_recv.size) {
        /* No more data: signal an error so the state machine terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remaining = g_recv.size - g_recv.pos;
    size_t n = (size_t)buf_len < remaining ? (size_t)buf_len : remaining;
    memcpy(buf, g_recv.data + g_recv.pos, n);
    g_recv.pos += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written so the encode path proceeds to wait. */
    return buf_len;
}

int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least a couple of bytes to form any packet header. */
    if (size < 4) {
        return 0;
    }

    /* Carve a small control byte to pick the rx_buf size. The crux of the
     * bug is a mismatch between the rx_buf allocation and the number of
     * bytes the recv callback is willing to deliver. We deliberately keep
     * rx_buf small (as the original fuzzer did with its per-call buffers)
     * so that an over-long decoded packet overruns it. */
    const uint8_t ctrl = data[0];
    const uint8_t* payload = data + 1;
    size_t payload_size = size - 1;

    /* Choose an rx_buf size that is small and varied, to maximise the
     * chance of the length mismatch that triggers the OOB write. */
    int rx_buf_len = 16 + (int)(ctrl % 112); /* 16..127 */
    int tx_buf_len = 256;

    byte* rx_buf = (byte*)malloc((size_t)rx_buf_len);
    byte* tx_buf = (byte*)malloc((size_t)tx_buf_len);
    MqttClient* client = (MqttClient*)malloc(sizeof(MqttClient));
    MqttNet* net = (MqttNet*)malloc(sizeof(MqttNet));
    if (rx_buf == nullptr || tx_buf == nullptr ||
        client == nullptr || net == nullptr) {
        free(rx_buf); free(tx_buf); free(client); free(net);
        return 0;
    }

    memset(client, 0, sizeof(MqttClient));
    memset(net, 0, sizeof(MqttNet));
    memset(rx_buf, 0, (size_t)rx_buf_len);
    memset(tx_buf, 0, (size_t)tx_buf_len);

    net->connect    = fuzz_connect;
    net->read       = fuzz_recv;
    net->write      = fuzz_write;
    net->disconnect = fuzz_disconnect;
    net->context    = nullptr;

    int rc = MqttClient_Init(client, net,
                             /* msg_cb */ nullptr,
                             tx_buf, tx_buf_len,
                             rx_buf, rx_buf_len,
                             /* cmd_timeout_ms */ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf); free(tx_buf); free(client); free(net);
        return 0;
    }

    /* Point the recv callback at the fuzz bytes verbatim. These bytes are
     * drained by MqttPacket_Read exactly as a real network stream would
     * be, preserving the reference harness's bytes-to-API mapping. */
    g_recv.data = payload;
    g_recv.size = payload_size;
    g_recv.pos  = 0;

    /* Anchor path: MqttClient_Unsubscribe. Its ack object (an
     * MqttUnsubscribeAck) is the packet_obj driven through WaitType ->
     * DecodePacket. We also skip the send stage by setting stat to
     * MQTT_MSG_WAIT so we go straight into the receive/decode path that
     * contains the faulting frame. */
    MqttUnsubscribe unsub;
    memset(&unsub, 0, sizeof(unsub));

    /* Force straight into the wait-for-ack (receive/decode) path. */
    unsub.stat = MQTT_MSG_WAIT;
    unsub.packet_id = (word16)((payload_size >= 2)
                                ? ((payload[0] << 8) | payload[1])
                                : 0);

    /* Drive into the region. The sanitizer, not the return code, is the
     * oracle here: a sibling bug manifests as an OOB write inside
     * MqttClient_DecodePacket regardless of what rc comes back. */
    (void)MqttClient_Unsubscribe(client, &unsub);

    /* Exercise the re-entrant / repeated-use route a second time with the
     * remaining (already consumed-or-not) stream state reset, to catch
     * siblings that depend on leftover client->packet state across calls. */
    if (g_recv.pos < g_recv.size) {
        MqttUnsubscribe unsub2;
        memset(&unsub2, 0, sizeof(unsub2));
        unsub2.stat = MQTT_MSG_WAIT;
        unsub2.packet_id = unsub.packet_id;
        (void)MqttClient_Unsubscribe(client, &unsub2);
    }

    free(rx_buf);
    free(tx_buf);
    free(client);
    free(net);
    return 0;
}
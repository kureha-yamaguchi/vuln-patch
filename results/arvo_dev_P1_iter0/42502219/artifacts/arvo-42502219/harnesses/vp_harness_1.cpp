#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ----------------------------------------------------------------------------
 * Harness driving the fuzz input into MqttClient_WaitMessage ->
 * MqttClient_WaitType -> MqttClient_DecodePacket -> MqttDecode_Disconnect ->
 * MqttDecode_Props -> MqttDecode_Vbi.
 *
 * The PoC is a raw MQTT packet (first byte 0x40 etc.). The reference harness
 * feeds the raw fuzz bytes to the client through the recv() network callback
 * with no re-encoding; we do the same so the recorded PoC stays valid, then we
 * also drive sibling decode paths (any packet type, not just DISCONNECT) by
 * simply letting WaitMessage classify whatever the input bytes decode to.
 * -------------------------------------------------------------------------- */

namespace {

struct FuzzFeed {
    const uint8_t* data;
    size_t         size;
    size_t         pos;
};

/* recv callback: hand the fuzz bytes to the client's read path verbatim. */
int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzFeed* f = static_cast<FuzzFeed*>(context);
    if (f == nullptr || buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t remaining = (f->pos <= f->size) ? (f->size - f->pos) : 0;
    if (remaining == 0) {
        /* Nothing left: signal end so the client stops instead of spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t want = static_cast<size_t>(buf_len);
    size_t n = (want < remaining) ? want : remaining;
    memcpy(buf, f->data + f->pos, n);
    f->pos += n;
    return static_cast<int>(n);
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least a minimal MQTT fixed header to make any progress. */
    if (size < 2)
        return 0;

    /* Fixed-size rx/tx scratch buffers, like the reference harness allocates
     * in Initialize(). Keep them modest; the overflow is a READ past the end
     * of the decoded rx region, which ASan catches against these allocations. */
    const int kRxBufSize = 1024;
    const int kTxBufSize = 1024;

    byte* rx_buf = static_cast<byte*>(malloc(kRxBufSize));
    byte* tx_buf = static_cast<byte*>(malloc(kTxBufSize));
    MqttClient* client = static_cast<MqttClient*>(malloc(sizeof(MqttClient)));
    MqttNet* net = static_cast<MqttNet*>(malloc(sizeof(MqttNet)));
    if (rx_buf == nullptr || tx_buf == nullptr ||
        client == nullptr || net == nullptr) {
        free(rx_buf);
        free(tx_buf);
        free(client);
        free(net);
        return 0;
    }

    FuzzFeed feed;
    feed.data = data;
    feed.size = size;
    feed.pos  = 0;

    memset(net, 0, sizeof(*net));
    net->connect    = fuzz_connect;
    net->read       = fuzz_recv;
    net->write      = fuzz_write;
    net->disconnect = fuzz_disconnect;
    net->context    = &feed;

    memset(client, 0, sizeof(*client));

    int rc = MqttClient_Init(client, net, nullptr,
                             tx_buf, kTxBufSize,
                             rx_buf, kRxBufSize,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        free(client);
        free(net);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure MQTT v5 property decode paths (MqttDecode_Props) are taken, which
     * is the call graph the crash report walks. */
    client->protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the input through the decode path. WaitMessage reads a packet via
     * our recv callback (the fuzz bytes), classifies it by type, and dispatches
     * to the per-type decoder. For a DISCONNECT packet this reaches
     * MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi, which is the
     * original crash. For other packet types (PUBLISH, *_ACK, AUTH, ...) it
     * reaches sibling decoders that share the same unchecked-property-length
     * root cause -- exactly the siblings we want to surface. Mutation of the
     * PoC's first byte flips between all these packet types for free. */
    for (int i = 0; i < 4; i++) {
        rc = MqttClient_WaitMessage(client, 1000);
        if (rc != MQTT_CODE_SUCCESS)
            break;
        /* Re-entrant use: let the client try to decode subsequent packets from
         * the remaining fuzz bytes, exercising the decode state machine again. */
        if (feed.pos >= feed.size)
            break;
    }

    /* Also exercise MqttClient_WaitMessage_ex directly with a fresh feed to hit
     * the sibling entry point along the same path. */
    feed.pos = 0;
    MqttObject obj;
    memset(&obj, 0, sizeof(obj));
    (void)MqttClient_WaitMessage_ex(client, &obj, 1000);

    /* Teardown */
    (void)MqttClient_DeInit(client);

    free(rx_buf);
    free(tx_buf);
    free(client);
    free(net);

    return 0;
}
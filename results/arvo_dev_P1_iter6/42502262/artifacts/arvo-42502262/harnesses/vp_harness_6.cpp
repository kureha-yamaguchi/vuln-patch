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
 * H5: MqttClient_Connect route into MqttClient_WaitType / MqttClient_HandlePacket
 *     / MqttClient_DecodePacket.
 *
 * MqttClient_Connect calls MqttClient_WaitType(client, &connect->ack,
 * MQTT_PACKET_TYPE_CONNECT_ACK, ...). The broker reply (fuzzer-fed via the recv
 * callback) carries a fixed-header type nibble chosen by the fuzzer. When the
 * matching logic accepts a reply whose type is NOT a CONNACK (e.g. PUBLISH,
 * SUBACK, PUBACK), DecodePacket casts the small &connect->ack object to the
 * larger struct for that wire type and writes protocol_level / packet_id past
 * the end — same unchecked wire-type assumption as the original unsubscribe
 * crash, but reached through the connect handshake path (which no accepted
 * harness drives).
 *
 * The fuzz bytes drive the recv callback directly (no re-encoding), so the
 * recorded PoC stays a valid seed: its bytes are the broker's reply stream.
 */

/* ---- transport feeding the fuzzed broker reply ---- */

namespace {

struct ReplyFeed {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

ReplyFeed g_feed;

int fuzz_connect_cb(void* /*context*/, const char* /*host*/,
                    word16 /*port*/, int /*timeout_ms*/)
{
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv_cb(void* /*context*/, byte* buf, int buf_len, int /*timeout_ms*/)
{
    if (buf_len <= 0) {
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    if (g_feed.pos >= g_feed.len) {
        /* nothing left: force the read loop to terminate */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t avail = g_feed.len - g_feed.pos;
    size_t want = (size_t)buf_len;
    size_t n = want < avail ? want : avail;
    memcpy(buf, g_feed.buf + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

int fuzz_write_cb(void* /*context*/, const byte* /*buf*/, int buf_len,
                  int /*timeout_ms*/)
{
    /* pretend the whole packet went out */
    return buf_len;
}

int fuzz_disconnect_cb(void* /*context*/)
{
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* Need at least a couple of control bytes plus a reply body. */
    if (size < 4) {
        return 0;
    }

    /* Carve two control bytes, leave the rest as the raw broker reply.
     * We deliberately do NOT clamp the reply's type nibble to CONNACK — the
     * whole point is to let the fuzzer feed any type into the CONNACK-waiting
     * object. */
    const uint8_t ctrl0 = data[0];
    const uint8_t ctrl1 = data[1];

    /* The remainder is the broker's reply stream, fed verbatim to recv(). */
    g_feed.buf = data + 2;
    g_feed.len = size - 2;
    g_feed.pos = 0;

    /* Buffers for the client. Sized to hold a typical packet; the reply is
     * capped by recv() to what we hand out. */
    const int BUF_SZ = 1024;
    std::vector<uint8_t> tx_buf(BUF_SZ, 0);
    std::vector<uint8_t> rx_buf(BUF_SZ, 0);

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect    = fuzz_connect_cb;
    net.read       = fuzz_recv_cb;
    net.write      = fuzz_write_cb;
    net.disconnect = fuzz_disconnect_cb;
    net.context    = nullptr;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ nullptr,
                             tx_buf.data(), BUF_SZ,
                             rx_buf.data(), BUF_SZ,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Variant: v5 enables the props-decode branch inside DecodePacket, giving
     * an additional way to write past the ack object. Pick the protocol level
     * from a control byte so the fuzzer can toggle v3.1.1 vs v5 behaviour. */
    client.protocol_level = (ctrl0 & 1) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                        : MQTT_CONNECT_PROTOCOL_LEVEL_4;
#else
    (void)ctrl0;
#endif

    /* Heap-allocate the connect struct so an overflow of its embedded ack lands
     * on the heap (matching the original crash's allocation shape). */
    MqttConnect* connect = (MqttConnect*)calloc(1, sizeof(MqttConnect));
    if (connect == nullptr) {
        return 0;
    }

    std::string client_id = "fuzzclient";

    connect->keep_alive_sec = 60;
    connect->clean_session  = 1;
    connect->client_id      = client_id.c_str();
    connect->stat           = MQTT_MSG_BEGIN;
#ifdef WOLFMQTT_V5
    connect->protocol_level = client.protocol_level;
    /* ctrl1 can request properties on the outbound side without affecting the
     * fuzzed reply parsing; leave unset to keep per-input work small. */
    (void)ctrl1;
#else
    (void)ctrl1;
#endif

    /* Primary entry: drives WaitType(&connect->ack, CONNECT_ACK, ...), which
     * reads the fuzzed reply, DecodePackets it according to its wire type, and
     * — if the type is not CONNACK — writes a larger struct into the small
     * ack object. */
    (void)MqttClient_Connect(&client, connect);

    /* Do not free what the library may still reference via pendResp lists in
     * multithread builds; in single-thread builds nothing retains it, but we
     * keep teardown minimal and let the process-wide allocator reclaim on exit
     * boundaries. Free only our own heap object. */
#ifdef WOLFMQTT_V5
    if (connect->ack.props != nullptr) {
        MqttClient_PropsFree(connect->ack.props);
    }
#endif
    free(connect);

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* MQTT-SN public API (shipped in the same installed header tree) */
#include <wolfmqtt/mqtt_sn_client.h>

/* ------------------------------------------------------------------ */
/* Fake network: feed fuzz bytes straight into the recv path, exactly  */
/* like the reference harness's mqtt_recv -> fuzzer->recv().           */
/* ------------------------------------------------------------------ */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t         size;
    size_t         pos;
};

FuzzState g_state;

int net_connect(void* ctx, const char* host, word16 port, int timeout_ms) {
    (void)ctx; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int net_read(void* ctx, byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0) return 0;

    FuzzState* st = &g_state;
    if (st->pos >= st->size) {
        /* nothing left -> signal error so the wait loop terminates */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = st->size - st->pos;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, st->data + st->pos, n);
    st->pos += n;
    return (int)n;
}

int net_write(void* ctx, const byte* buf, int buf_len, int timeout_ms) {
    (void)ctx; (void)buf; (void)timeout_ms;
    /* pretend the whole thing went out */
    return buf_len;
}

int net_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* One-time-ish client objects. We re-init per input (cheap) but keep the
 * big heap buffers static so the rx_buf allocation matches the reference
 * harness's single Initialize()-time allocation shape. */
constexpr int kBufSize = 1024;

struct Harness {
    MqttClient client;
    MqttNet    net;
    byte       tx_buf[kBufSize];
    byte       rx_buf[kBufSize];
    bool       inited = false;
};

Harness* g_h = nullptr;

Harness* GetHarness() {
    if (g_h == nullptr) {
        g_h = new Harness();
        memset(&g_h->net, 0, sizeof(g_h->net));
        g_h->net.connect    = net_connect;
        g_h->net.read       = net_read;
        g_h->net.write      = net_write;
        g_h->net.disconnect = net_disconnect;
        g_h->net.context    = nullptr;
    }
    return g_h;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    Harness* h = GetHarness();

    /* (Re)initialise the client for this input. MqttClient_Init wires the
     * rx_buf / tx_buf and sets up the net callbacks -- the same init the
     * reference harness performs. */
    int rc = MqttClient_Init(&h->client, &h->net,
                             /* msgCb */ nullptr,
                             h->tx_buf, kBufSize,
                             h->rx_buf, kBufSize,
                             /* cmd_timeout_ms */ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    h->client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Point the fake network at the raw fuzz bytes. This preserves the
     * reference harness's byte-to-API mapping: the recorded PoC's bytes
     * flow unmodified into MqttPacket_Read / SN_Decode_* via net_read.
     *
     * Note: the SN wait loop reads a length-prefixed SN frame; the
     * length byte and message-type byte are the first two bytes of the
     * fuzzer-owned stream, and the fuzzer owns the whole range (not
     * clamped), so a length byte that exceeds the received bytes drives
     * client->packet.buf_len / SN_Decode_* arithmetic past the end --
     * exactly the "trust the length field" assumption of H8. */
    g_state.data = data;
    g_state.size = size;
    g_state.pos  = 0;

    /* Route-in through an MQTT-SN public entry point so the SN wait loop
     * (SN_Client_WaitType -> SN_Client_HandlePacket) runs against our
     * fuzzed frames. We take several SN entry points in turn so one
     * input can exercise GWINFO / CONNACK / REGISTER / general message
     * dispatch, all of which SN_Client_HandlePacket decodes with the
     * unchecked client->packet.buf_len. */

#if defined(WOLFMQTT_SN)
    {
        /* 1) Search for a gateway: SN_Client_SearchGW waits for a GWINFO
         *    frame which SN_Decode_GWInfo parses using buf_len. */
        SN_SearchGw search;
        memset(&search, 0, sizeof(search));
        search.radius = 0;
        (void)SN_Client_SearchGW(&h->client, &search);

        /* reset stream so the next entry re-reads from the top */
        g_state.pos = 0;

        /* 2) Connect: waits for a CONNACK frame; SN_Client_HandlePacket's
         *    CONNACK case does rx_buf[buf_len-1], an index driven purely
         *    by the fuzzed length prefix. */
        SN_Connect connect;
        memset(&connect, 0, sizeof(connect));
        connect.keep_alive_sec = 60;
        connect.clean_session  = 1;
        connect.client_id      = "fz";
        connect.protocol_level = SN_PROTOCOL_ID;
        (void)SN_Client_Connect(&h->client, &connect);

        g_state.pos = 0;

        /* 3) General wait: pumps whatever SN message type the fuzzed
         *    frame declares through the full SN_Client_HandlePacket
         *    dispatch (REGISTER / WILLTOPICREQ / WILLMSGREQ / ...). */
        (void)SN_Client_WaitMessage(&h->client, 100);
    }
#else
    /* If the SN dialect is not compiled in this configuration, still
     * drive the generic v5 wait loop so the recorded PoC (an MQTT v5
     * packet) reaches MqttClient_DecodePacket as in the reference
     * harness, keeping the byte-to-API mapping intact. */
    (void)MqttClient_WaitMessage(&h->client, 100);
#endif

    return 0;
}
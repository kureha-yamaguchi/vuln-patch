#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* ---- global state for the recv callback ---- */
static const uint8_t* g_data = nullptr;
static size_t         g_size = 0;
static size_t         g_pos  = 0;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    if (g_pos >= g_size) {
        /* No more bytes: signal error so WaitMessage stops rather than
           spinning forever. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_size - g_pos;
    int n = (int)(avail < (size_t)buf_len ? avail : (size_t)buf_len);
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- one-time-initialized objects ---- */
static bool      g_init = false;
static MqttClient g_client;
static MqttNet    g_net;

#define RX_BUF_SIZE 1024
#define TX_BUF_SIZE 1024
static byte g_rx_buf[RX_BUF_SIZE];
static byte g_tx_buf[TX_BUF_SIZE];

static int message_cb(MqttClient* client, MqttMessage* msg,
                      byte msg_new, byte msg_done) {
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

static void ensure_init(void) {
    if (g_init)
        return;

    memset(&g_net, 0, sizeof(g_net));
    g_net.connect    = fuzz_connect;
    g_net.read       = fuzz_recv;
    g_net.write      = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context    = nullptr;

    memset(&g_client, 0, sizeof(g_client));

    MqttClient_Init(&g_client, &g_net, message_cb,
                    g_tx_buf, TX_BUF_SIZE,
                    g_rx_buf, RX_BUF_SIZE,
                    1000);

    g_init = true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2)
        return 0;

    ensure_init();

    /* Reset per-input wire cursor. The recv callback serves these bytes
       verbatim as the incoming socket stream -- exactly the byte-to-API
       mapping the reference harness relies on so the recorded PoC remains
       a valid seed. */
    g_data = data;
    g_size = size;
    g_pos  = 0;

    /* Reset parser/message state so each input starts fresh. The library
       owns rx_buf / tx_buf; do not free them. */
    g_client.packet.stat   = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.read.pos      = 0;
    g_client.read.len      = 0;
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    g_client.msg.stat = MQTT_MSG_BEGIN;

    /* H7: force the MQTT v5 property-decode path so that DISCONNECT
       (and any other v5 packet in the stream) runs MqttDecode_Props /
       MqttDecode_Vbi with the wrap-prone buf_len arithmetic.  The fixed
       header's remaining-length VBI (owned by the fuzzer) can claim more
       bytes than MqttPacket_Read actually delivered, desynchronising
       rx_payload from rx_buf_len. */
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive the DISCONNECT (and sibling v5 packet) decode path through the
       real public API.  This reaches:
         MqttClient_WaitMessage -> _ex -> WaitType -> DecodePacket
           -> MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi
       The recorded PoC's bytes flow unmodified into the rx_buf via the
       recv callback. */
    int rc = MqttClient_WaitMessage(&g_client, 1000);
    (void)rc;

    /* Free any properties the decode may have attached, so repeated runs do
       not leak and the next input starts clean.  Guard each pointer. */
#ifdef WOLFMQTT_V5
    if (g_client.msg.disconnect.props != nullptr) {
        MqttProps_Free(g_client.msg.disconnect.props);
        g_client.msg.disconnect.props = nullptr;
    }
    if (g_client.msg.connect_ack.props != nullptr) {
        MqttProps_Free(g_client.msg.connect_ack.props);
        g_client.msg.connect_ack.props = nullptr;
    }
    if (g_client.msg.publish.props != nullptr) {
        MqttProps_Free(g_client.msg.publish.props);
        g_client.msg.publish.props = nullptr;
    }
    if (g_client.msg.publish_resp.props != nullptr) {
        MqttProps_Free(g_client.msg.publish_resp.props);
        g_client.msg.publish_resp.props = nullptr;
    }
    if (g_client.msg.auth.props != nullptr) {
        MqttProps_Free(g_client.msg.auth.props);
        g_client.msg.auth.props = nullptr;
    }
#endif

    return 0;
}
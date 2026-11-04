#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- fuzz input delivery state (the recv callback serves these bytes) ---- */
static const uint8_t* g_buf = nullptr;
static size_t g_len = 0;
static size_t g_pos = 0;

static int fuzz_connect(void *context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remain = (g_pos < g_len) ? (g_len - g_pos) : 0;
    if (remain == 0) {
        /* nothing left: signal error so the client stops reading */
        return MQTT_CODE_ERROR_NETWORK;
    }
    int n = (int)((remain < (size_t)buf_len) ? remain : (size_t)buf_len);
    memcpy(buf, g_buf + g_pos, (size_t)n);
    g_pos += (size_t)n;
    return n;
}

static int fuzz_write(void *context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}

static int fuzz_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- one-time library/client setup ---- */
#define FUZZ_RX_SIZE 1024
#define FUZZ_TX_SIZE 1024

static MqttClient g_client;
static MqttNet    g_net;
static byte       g_rx_buf[FUZZ_RX_SIZE];
static byte       g_tx_buf[FUZZ_TX_SIZE];
static bool       g_inited = false;

static int fuzz_msg_cb(MqttClient *client, MqttMessage *message,
                       byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

static bool Initialize(void)
{
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect = fuzz_connect;
    g_net.read    = fuzz_recv;
    g_net.write   = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context = &g_client;

    int rc = MqttClient_Init(&g_client, &g_net, fuzz_msg_cb,
                             g_rx_buf, FUZZ_RX_SIZE,
                             g_tx_buf, FUZZ_TX_SIZE,
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    /* Protocol level 5 so v5 props are decoded in CONNACK/DISCONNECT/etc. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
    return true;
}

/* Reset per-input state that the client keeps between calls, so the
 * recv-driven state machine starts fresh each time. */
static void ResetClientState(void)
{
    /* message-level state machine lives in each packet object's MqttMsgStat.
     * Reset the aggregate msg object used by WaitMessage. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    /* reset packet-read bookkeeping */
    memset(&g_client.packet, 0, sizeof(g_client.packet));
    /* reset socket read/write progress accumulators */
    memset(&g_client.read, 0, sizeof(g_client.read));
    memset(&g_client.write, 0, sizeof(g_client.write));
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return 0;

    if (!g_inited) {
        if (!Initialize())
            return 0;
        g_inited = true;
    }

    /* ======================================================================
     * ANCHOR: feed the raw fuzz bytes to the client's recv stream exactly as
     * the reference harness does (no length prefix, no re-encoding). The PoC
     * is an MQTT byte stream; WaitMessage drives MqttClient_DecodePacket which
     * reaches MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi.
     * ====================================================================== */
    g_buf = data;
    g_len = size;
    g_pos = 0;
    ResetClientState();

    /* This is the PoC's own path (DISCONNECT etc. via generic WaitMessage). */
    (void)MqttClient_WaitMessage(&g_client, 1000);

    /* ======================================================================
     * EXPLORE (H2): v5 CONNACK during the connect handshake.
     *
     * MqttClient_Connect waits for a CONNACK (MqttClient_WaitType with
     * wait_type == CONNECT_ACK). When protocol_level >= 5, MqttDecode_ConnectAck
     * calls MqttDecode_Props on the CONNACK tail with the same unchecked
     * property-body arithmetic. We build a CONNACK container in the harness and
     * splice the fuzz bytes into the fields that matter (ack flags, reason code,
     * props-len VBI and property bodies).
     *
     * Container: 0x20 <remain-len VBI> <ack flags> <reason code> <props...>
     * The fuzzer owns everything after the type byte.
     * ====================================================================== */
    {
        /* Build a CONNACK packet whose tail is the fuzz-controlled props. */
        static byte connack[FUZZ_RX_SIZE];
        size_t payload_avail = size;
        /* leave room for: type(1) + remain-len(up to 4) */
        if (payload_avail > FUZZ_RX_SIZE - 8)
            payload_avail = FUZZ_RX_SIZE - 8;

        size_t idx = 0;
        connack[idx++] = (byte)(MQTT_PACKET_TYPE_CONNECT_ACK << 4); /* 0x20 */

        /* remaining length = the fuzz payload size (as a VBI). The fuzz bytes
         * themselves provide ack-flags, reason-code, props-len VBI and the
         * property bodies, so give libFuzzer the whole range unclamped. */
        word32 remain = (word32)payload_avail;
        /* encode VBI */
        do {
            byte enc = (byte)(remain & 0x7F);
            remain >>= 7;
            if (remain > 0)
                enc |= 0x80;
            connack[idx++] = enc;
        } while (remain > 0 && idx < 5);

        /* splice the fuzz bytes in as the CONNACK variable header + props */
        memcpy(connack + idx, data, payload_avail);
        idx += payload_avail;

        g_buf = connack;
        g_len = idx;
        g_pos = 0;

        /* Fresh client state for the handshake path. */
        ResetClientState();

        MqttConnect mc;
        memset(&mc, 0, sizeof(mc));
        mc.keep_alive_sec = 60;
        mc.clean_session  = 1;
        mc.client_id      = "fuzz";
#ifdef WOLFMQTT_V5
        mc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        /* MqttClient_Connect: encodes CONNECT (write swallowed), then waits
         * for CONNACK which our recv callback serves from the spliced buffer,
         * reaching MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi. */
        (void)MqttClient_Connect(&g_client, &mc);
    }

    /* ======================================================================
     * EXPLORE (second route): drive the generic WaitMessage again on the
     * CONNACK-shaped buffer so a different parsed state is exercised via the
     * out-of-order message decode path.
     * ====================================================================== */
    {
        g_buf = data;
        g_len = size;
        g_pos = 0;
        ResetClientState();
        (void)MqttClient_WaitMessage(&g_client, 1000);
    }

    return 0;
}
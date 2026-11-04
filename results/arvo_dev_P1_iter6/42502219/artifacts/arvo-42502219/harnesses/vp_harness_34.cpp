#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------------------------------------------------------------------ *
 * H8: SN_Client_HandlePacket (MQTT-SN dialect) route into the
 * same "trust the wire length field" root cause.
 *
 * We drive the public SN_Client_* API (SN_Client_SearchGW /
 * SN_Client_Connect) which spins the SN wait loop
 * (SN_Client_WaitType -> SN_Client_HandlePacket), feeding it SN
 * frames carved from the fuzz bytes through a fake recv callback.
 *
 * To keep the recorded PoC a valid seed, we ALSO run the anchored
 * MQTT v5 route first: a client whose fake recv returns the raw
 * (data,size) bytes and a MqttClient_WaitMessage() call, exactly
 * as the reference harness does. That preserves the PoC's
 * bytes-to-API mapping so the anchored crash still reproduces,
 * while the SN route explores the sibling site.
 * ------------------------------------------------------------------ */

#ifndef MQTT_MAX_PACKET_SZ
#define FUZZ_RX_BUF_SZ 4096
#else
#define FUZZ_RX_BUF_SZ MQTT_MAX_PACKET_SZ
#endif

namespace {

/* A simple feed buffer the fake recv callback pulls from. */
struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

/* Fake network callbacks --------------------------------------------- */

static int fuzz_net_connect(void* context, const char* host, word16 port,
                            int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_net_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FeedState* fs = static_cast<FeedState*>(context);
    if (fs == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (fs->pos >= fs->size) {
        /* No more bytes: signal a clean read error so the wait loop
         * terminates instead of spinning forever. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = fs->size - fs->pos;
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, fs->data + fs->pos, n);
    fs->pos += n;
    return (int)n;
}

static int fuzz_net_write(void* context, const byte* buf, int buf_len,
                          int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int fuzz_net_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Message callback for incoming publish data. */
static int fuzz_msg_cb(MqttClient* client, MqttMessage* message,
                       byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2) {
        return 0;
    }

    /* ---- Buffers owned by us; big enough for the rx/tx paths. ---- */
    static byte tx_buf[FUZZ_RX_BUF_SZ];
    static byte rx_buf[FUZZ_RX_BUF_SZ];

    /* =============================================================== *
     * ANCHOR: MQTT v5 route (preserves the recorded PoC mapping).
     * Feed the raw fuzz bytes verbatim through the fake recv and run
     * MqttClient_WaitMessage() so the DISCONNECT/property over-read
     * path (the original crash) stays reachable on the vulnerable
     * build.
     * =============================================================== */
    {
        FeedState fs;
        fs.data = data;
        fs.size = size;
        fs.pos  = 0;

        MqttNet net;
        memset(&net, 0, sizeof(net));
        net.connect    = fuzz_net_connect;
        net.read       = fuzz_net_recv;
        net.write      = fuzz_net_write;
        net.disconnect = fuzz_net_disconnect;
        net.context    = &fs;

        MqttClient client;
        memset(&client, 0, sizeof(client));

        int rc = MqttClient_Init(&client, &net, fuzz_msg_cb,
                                 tx_buf, (int)sizeof(tx_buf),
                                 rx_buf, (int)sizeof(rx_buf),
                                 1000 /* timeout_ms */);
        if (rc == MQTT_CODE_SUCCESS) {
#ifdef WOLFMQTT_V5
            /* Force the v5 property path so MqttDecode_Props runs. */
            client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            /* Drive the decode/wait loop over the raw PoC bytes. */
            (void)MqttClient_WaitMessage(&client, 1000);
        }
    }

    /* =============================================================== *
     * EXPLORE (H8): MQTT-SN dialect route.
     * Build SN frames: [1-byte length][1-byte msg type][body...].
     * The fuzzer owns the length byte and the body, so it can make
     * the declared length disagree with the bytes actually delivered.
     * We drive the public SN_Client_* entry points which spin the SN
     * wait loop into SN_Client_HandlePacket -> SN_Decode_* / direct
     * rx_buf[buf_len-1] indexing.
     * =============================================================== */
#if defined(WOLFMQTT_SN)
    {
        /* Carve a control byte to vary which SN entry we drive and
         * how many leading bytes we skip, giving libFuzzer mutation
         * room over the framing. */
        uint8_t ctrl = data[0];
        size_t skip  = (size_t)(data[1] % 4); /* 0..3 */
        if (skip > size) skip = 0;

        /* The SN body is the remainder after the skip. We do NOT
         * normalise/clamp the embedded SN length byte: the first body
         * byte is the SN packet length, fully fuzzer-controlled, so
         * it can exceed what recv delivers. */
        const uint8_t* body = data + skip;
        size_t body_len = size - skip;

        FeedState fs;
        fs.data = body;
        fs.size = body_len;
        fs.pos  = 0;

        MqttNet net;
        memset(&net, 0, sizeof(net));
        net.connect    = fuzz_net_connect;
        net.read       = fuzz_net_recv;
        net.write      = fuzz_net_write;
        net.disconnect = fuzz_net_disconnect;
        net.context    = &fs;

        MqttClient client;
        memset(&client, 0, sizeof(client));

        static byte sn_tx_buf[FUZZ_RX_BUF_SZ];
        static byte sn_rx_buf[FUZZ_RX_BUF_SZ];

        int rc = MqttClient_Init(&client, &net, fuzz_msg_cb,
                                 sn_tx_buf, (int)sizeof(sn_tx_buf),
                                 sn_rx_buf, (int)sizeof(sn_rx_buf),
                                 1000 /* timeout_ms */);
        if (rc == MQTT_CODE_SUCCESS) {
            switch (ctrl % 3) {
                case 0: {
                    /* SearchGW drives the SN wait loop expecting
                     * GWINFO; the decoded buffer is the fuzzer body,
                     * so SN_Decode_GWInfo / rx_buf indexing sees an
                     * unchecked length. */
                    (void)SN_Client_SearchGW(&client, (byte)(data[0] & 0x0F));
                    break;
                }
                case 1: {
                    /* Connect drives the wait loop expecting CONNACK;
                     * HandlePacket does rx_buf[buf_len-1] with no
                     * cross-check against the real received length. */
                    SN_Connect connect;
                    memset(&connect, 0, sizeof(connect));
                    connect.keep_alive_sec = 60;
                    connect.clean_session  = 1;
                    connect.client_id      = "fz";
                    connect.protocol_level = 1;
                    (void)SN_Client_Connect(&client, &connect);
                    break;
                }
                default: {
                    /* Generic wait: let the SN dispatcher pick based
                     * on the message-type byte the fuzzer supplied. */
                    SN_Object obj;
                    memset(&obj, 0, sizeof(obj));
                    (void)SN_Client_WaitMessage(&client, 1000);
                    break;
                }
            }
        }
    }
#endif /* WOLFMQTT_SN */

    return 0;
}
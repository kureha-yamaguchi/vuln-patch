#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- global I/O state feeding the recv callback ---- */
static const uint8_t* g_feed = nullptr;
static size_t g_feed_len = 0;
static size_t g_feed_pos = 0;

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_feed_pos < g_feed_len) ? (g_feed_len - g_feed_pos) : 0;
    if (avail == 0) {
        /* No more bytes: signal error so MqttPacket_Read returns <= 0 */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_feed + g_feed_pos, n);
    g_feed_pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* ---- persistent client / net / buffers ---- */
static MqttClient g_client;
static MqttNet    g_net;
static bool       g_init = false;

#define RX_BUF_SZ 1024
#define TX_BUF_SZ 1024
static byte g_rx_buf[RX_BUF_SZ];
static byte g_tx_buf[TX_BUF_SZ];

static int msg_cb(MqttClient* client, MqttMessage* message,
                  byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

static void ensure_init() {
    if (g_init) return;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = fuzz_connect;
    g_net.read       = fuzz_recv;
    g_net.write      = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context    = nullptr;

    MqttClient_Init(&g_client, &g_net, msg_cb,
                    g_tx_buf, TX_BUF_SZ,
                    g_rx_buf, RX_BUF_SZ,
                    1000 /* cmd timeout ms */);

#ifdef WOLFMQTT_V5
    /* Take the v5 property path in the decoders */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_init = true;
}

/* Run one WaitMessage pass over a prepared byte feed. */
static void run_feed(const uint8_t* buf, size_t len) {
    g_feed = buf;
    g_feed_len = len;
    g_feed_pos = 0;

    /* Reset per-call packet/message state so each feed is independent. */
    memset(&g_client.packet, 0, sizeof(g_client.packet));
    memset(&g_client.msg, 0, sizeof(g_client.msg));
#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    (void)MqttClient_WaitMessage(&g_client, 1000);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    ensure_init();

    if (size == 0) return 0;

    /* ---------------------------------------------------------------
     * ANCHOR: feed the raw fuzz bytes straight to MqttClient_WaitMessage
     * exactly as the reference harness ultimately does (recv callback
     * delivers (data,size) verbatim into client->rx_buf). This reproduces
     * the PoC path through MqttDecode_Disconnect / MqttDecode_Props /
     * MqttDecode_Vbi.
     * --------------------------------------------------------------- */
    run_feed(data, size);

    /* ---------------------------------------------------------------
     * EXPLORE (H7): build a v5 DISCONNECT (0xE0) whose fixed-header
     * remaining-length VBI claims MORE bytes than we actually supply,
     * then splice fuzz bytes into the reason-code / property-length
     * region. This drives MqttDecode_Disconnect with remain_len
     * desynchronised from rx_buf_len so the properties Vbi over-reads.
     *
     * The fuzzer OWNS the remaining-length value and trailing bytes;
     * we do not clamp them to a safe range.
     * --------------------------------------------------------------- */
    if (size >= 2) {
        std::vector<uint8_t> pkt;
        pkt.reserve(size + 8);

        /* Fixed header type byte: DISCONNECT. */
        pkt.push_back(0xE0);

        /* Remaining-length VBI taken from the fuzz bytes (up to 4 bytes),
         * fully fuzzer-controlled -- may claim far more than we provide. */
        size_t off = 0;
        uint8_t rl0 = data[off++];
        pkt.push_back(rl0);
        if ((rl0 & 0x80) && off < size) {
            uint8_t rl1 = data[off++];
            pkt.push_back(rl1);
            if ((rl1 & 0x80) && off < size) {
                uint8_t rl2 = data[off++];
                pkt.push_back(rl2);
                if ((rl2 & 0x80) && off < size) {
                    pkt.push_back(data[off++]);
                }
            }
        }

        /* Remaining body: reason code + property-length VBI + props,
         * spliced directly from the fuzz input so mutations explore
         * all the unchecked per-property length fields. */
        for (size_t i = off; i < size; i++) {
            pkt.push_back(data[i]);
        }

        if (pkt.size() <= RX_BUF_SZ) {
            run_feed(pkt.data(), pkt.size());
        }
    }

    /* ---------------------------------------------------------------
     * EXPLORE (bis): same crafted container but a short truncated feed,
     * so MqttPacket_Read returns fewer bytes than remain_len promises
     * yet the fixed-header remaining-length still claims a large body --
     * another way remain_len desyncs from the real received length.
     * --------------------------------------------------------------- */
    if (size >= 3) {
        std::vector<uint8_t> pkt;
        pkt.push_back(0xE0);
        /* A large remaining-length (0xFF 0xFF 0x7F ~= 2M) */
        pkt.push_back(0xFF);
        pkt.push_back(0xFF);
        pkt.push_back(0x7F);
        /* reason code + prop-length VBI + a little payload from fuzz bytes */
        size_t take = size < 16 ? size : 16;
        for (size_t i = 0; i < take; i++) {
            pkt.push_back(data[i]);
        }
        run_feed(pkt.data(), pkt.size());
    }

    return 0;
}
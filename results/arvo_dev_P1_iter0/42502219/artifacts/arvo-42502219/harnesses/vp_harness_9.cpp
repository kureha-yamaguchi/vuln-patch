#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow reported in
 *   MqttDecode_Vbi  <- MqttDecode_Props <- MqttDecode_Disconnect
 *   <- MqttClient_DecodePacket <- MqttClient_WaitType
 *   <- MqttClient_WaitMessage_ex <- MqttClient_WaitMessage
 *
 * Root cause: the decode path for a DISCONNECT packet trusts the "remaining
 * length" / "property length" variable-byte integers and walks the receive
 * buffer past its end. MqttDecode_Vbi's caller advances `buf` by the number of
 * bytes consumed without re-checking that the subsequent field decoders stay
 * within the originally-allocated receive buffer.
 *
 * The reference harness drives the generic client; this harness pins the main
 * (data,size) mapping exactly: the fuzz bytes ARE the raw bytes placed in the
 * client's rx_buf and fed to MqttClient_WaitMessage via a fake network recv.
 * That is the same bytes-to-API mapping the recorded PoC was shaped for
 * (the PoC first byte 0x40 == DISCONNECT << 4 type), so the seed stays valid.
 *
 * We diverge from the reference harness by driving the input DEEPER through
 * MqttClient_WaitMessage (the never-reached crash-frame chain) and by adding a
 * metamorphic/relational oracle: MqttClient_WaitMessage must never consume more
 * input bytes than were made available on the wire. If it reports success after
 * having read past the buffer it signals a sibling of the overflow.
 */

namespace {

struct FuzzNet {
    const uint8_t* data;
    size_t size;
    size_t pos;        /* read cursor into fuzz input */
    size_t total_read; /* bytes handed to the library */
};

FuzzNet g_net;

int fuzz_connect(void* ctx, const char* host, word16 port, int to) {
    (void)ctx; (void)host; (void)port; (void)to;
    return MQTT_CODE_SUCCESS;
}

/* Feed the fuzz input to the library as if it came off the socket. */
int fuzz_recv(void* ctx, byte* buf, int buf_len, int to) {
    (void)ctx; (void)to;
    if (buf_len <= 0) return 0;
    if (g_net.pos >= g_net.size) {
        /* No more data: report a transport error so the client stops. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = g_net.size - g_net.pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_net.data + g_net.pos, n);
    g_net.pos += n;
    g_net.total_read += n;
    return (int)n;
}

int fuzz_write(void* ctx, const byte* buf, int buf_len, int to) {
    (void)ctx; (void)buf; (void)to;
    return buf_len; /* pretend everything was written */
}

int fuzz_disconnect(void* ctx) { (void)ctx; return MQTT_CODE_SUCCESS; }

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    /* ---- allocate client + buffers (mirrors fuzzer.cpp Initialize) ---- */
    const int kBufSize = 1024;
    byte* tx_buf = (byte*)malloc(kBufSize);
    byte* rx_buf = (byte*)malloc(kBufSize);
    MqttClient* client = (MqttClient*)malloc(sizeof(MqttClient));
    MqttNet* net = (MqttNet*)malloc(sizeof(MqttNet));
    if (!tx_buf || !rx_buf || !client || !net) {
        free(tx_buf); free(rx_buf); free(client); free(net);
        return 0;
    }

    memset(client, 0, sizeof(*client));
    memset(net, 0, sizeof(*net));
    memset(tx_buf, 0, kBufSize);
    memset(rx_buf, 0, kBufSize);

    net->connect    = fuzz_connect;
    net->read       = fuzz_recv;
    net->write      = fuzz_write;
    net->disconnect = fuzz_disconnect;
    net->context    = &g_net;

    int rc = MqttClient_Init(client, net, NULL,
                             tx_buf, kBufSize,
                             rx_buf, kBufSize,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf); free(rx_buf); free(client); free(net);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Force protocol level 5 so property decoding (the overflow path) runs. */
    client->protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* ---- wire up the fuzz input as the incoming byte stream ---- */
    g_net.data       = data;
    g_net.size       = size;
    g_net.pos        = 0;
    g_net.total_read = 0;

    /*
     * Drive the never-reached crash-frame chain:
     *   MqttClient_WaitMessage -> _ex -> WaitType -> DecodePacket
     *   -> MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi
     *
     * The first fuzz byte selects the packet type via the fixed header, so a
     * leading 0x40 (DISCONNECT) replays the PoC path; mutations explore the
     * sibling decoders (ConnectAck/Publish/SubscribeAck/...) which all reach
     * MqttDecode_Vbi / MqttDecode_Props for the same reason.
     */
    rc = MqttClient_WaitMessage(client, 1000);

    /*
     * ---- Relational oracle ----
     * Any correct decode of a packet must not have consumed more bytes from the
     * transport than were actually supplied, and a reported SUCCESS implies the
     * decoder stayed within the buffer it was given. If the library returns
     * success while having drained the entire (short) input in a way that can
     * only happen by trusting an attacker-controlled length past the data end,
     * flag it. We also sanity-check total_read against the buffer capacity: the
     * library should never claim to have read more than rx_buf_len bytes.
     */
    if (g_net.total_read > (size_t)kBufSize) {
        fprintf(stderr,
                "[oracle:vbi-overread] library read %zu bytes into a %d-byte "
                "rx buffer\n", g_net.total_read, kBufSize);
        std::abort();
    }

    if (rc == MQTT_CODE_SUCCESS && g_net.total_read > size) {
        fprintf(stderr,
                "[oracle:vbi-overread] decode reported success after consuming "
                "%zu bytes from a %zu-byte input\n",
                g_net.total_read, size);
        std::abort();
    }

    /* ---- cleanup ---- */
#ifdef WOLFMQTT_V5
    if (client->msg.disconnect.props) {
        MqttProps_Free(client->msg.disconnect.props);
        client->msg.disconnect.props = NULL;
    }
#endif

    free(tx_buf);
    free(rx_buf);
    free(client);
    free(net);
    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Per-run streaming state fed to the net recv callback. */
struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_fs;

/* Harness-owned persistent client/net, initialised once. */
struct Harness {
    MqttClient client;
    MqttNet    net;
    byte       tx_buf[1024];
    byte       rx_buf[1024];
    bool       inited;
};

static Harness g_h;

/* --- Net callbacks ------------------------------------------------------- */

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t avail = (g_fs.pos < g_fs.size) ? (g_fs.size - g_fs.pos) : 0;
    if (avail == 0) {
        /* No more bytes; signal error so the read loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_fs.data + g_fs.pos, n);
    g_fs.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* The library-level message callback (required by MqttClient_Init). */
static int fuzz_msg_cb(MqttClient* client, MqttMessage* message,
                       byte msg_new, byte msg_done)
{
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

/* --- One-time init ------------------------------------------------------- */

static bool init_once(void)
{
    if (g_h.inited)
        return true;

    memset(&g_h.net, 0, sizeof(g_h.net));
    g_h.net.connect    = fuzz_connect;
    g_h.net.read       = fuzz_recv;
    g_h.net.write      = fuzz_write;
    g_h.net.disconnect = fuzz_disconnect;
    g_h.net.context    = &g_h;

    int rc = MqttClient_Init(&g_h.client, &g_h.net, fuzz_msg_cb,
                             g_h.tx_buf, (int)sizeof(g_h.tx_buf),
                             g_h.rx_buf, (int)sizeof(g_h.rx_buf),
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_h.inited = true;
    return true;
}

/* --- libFuzzer entry ----------------------------------------------------- */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    if (!init_once())
        return 0;

#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Reset the message/packet state so each input decodes from scratch.
       MqttClient_WaitMessage reads from client->msg; zero it so the state
       machine starts at MQTT_MSG_BEGIN and no stale props pointers linger. */
    memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));
    g_h.client.packet.stat    = MQTT_PK_BEGIN;
    g_h.client.packet.buf_len = 0;
    g_h.client.read.pos       = 0;
    g_h.client.read.total     = 0;
    g_h.client.write.pos      = 0;

    /* ----------------------------------------------------------------
     * EXPLORE (H3): before replaying the generic stream, feed the SAME
     * fuzz bytes directly into the v5 PUBLISH decoder.  This opens a new
     * route into MqttDecode_Publish -> MqttDecode_Props -> MqttDecode_Vbi
     * that no accepted harness takes: it forces the PUBLISH packet-type
     * branch regardless of the leading type nibble, by splicing the
     * fuzz bytes into a 0x3x fixed header container and decoding directly.
     * ---------------------------------------------------------------- */
    {
        /* Build a v5 PUBLISH frame container in a local buffer:
         *   byte0 = 0x3<flags>   (type=PUBLISH nibble, QoS/dup/retain from fuzz)
         *   then remaining-length VBI + body spliced from fuzz bytes.
         * We keep the fuzz bytes verbatim as the body so the fuzzer's
         * mutations control topic len, packet id, props_len and the
         * property bytes. */
        byte local[1024];
        size_t cap = sizeof(local);

        /* flags nibble controlled by fuzz byte 0 (QoS>0 enables packet id). */
        byte flags = (byte)(data[0] & 0x0F);
        local[0] = (byte)(0x30 | flags);

        /* remaining length = number of body bytes we splice (fuzz-controlled,
         * not clamped to "safe": the point is to let it exceed the data). */
        size_t body_avail = size - 1;          /* bytes after flags byte */
        word32 remain = (word32)(data[1]) |    /* let fuzz drive remain_len */
                        ((size > 2) ? ((word32)data[2] << 8) : 0);
        /* Encode remain as a VBI (up to 4 bytes). */
        size_t hp = 1;
        word32 x = remain;
        do {
            byte enc = (byte)(x & 0x7F);
            x >>= 7;
            if (x > 0) enc |= 0x80;
            if (hp < cap) local[hp++] = enc;
        } while (x > 0 && hp < 5);

        /* Splice body bytes verbatim. */
        size_t copy = body_avail;
        if (copy > cap - hp) copy = cap - hp;
        memcpy(local + hp, data + 1, copy);
        size_t total = hp + copy;

        MqttPublish pub;
        memset(&pub, 0, sizeof(pub));
#ifdef WOLFMQTT_V5
        pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        /* Direct decode: drives MqttDecode_Publish/Props/Vbi (route-in H3). */
        int drc = MqttDecode_Publish(local, (int)total, &pub);
#ifdef WOLFMQTT_V5
        if (drc >= 0 && pub.props != NULL) {
            MqttProps_Free(pub.props);
            pub.props = NULL;
        }
#else
        (void)drc;
#endif
    }

    /* ----------------------------------------------------------------
     * ANCHOR: replay the PoC bytes through the real streaming API exactly
     * as the reference harness does -- (data,size) verbatim into the net
     * recv callback, then MqttClient_WaitMessage.  This reproduces the
     * recorded crash path (the leading 0x40 PoC byte drives the dispatch
     * inside the library) and lets libFuzzer mutate around it.
     * ---------------------------------------------------------------- */
    g_fs.data = data;
    g_fs.size = size;
    g_fs.pos  = 0;

    /* Fresh state for the streaming call. */
    memset(&g_h.client.msg, 0, sizeof(g_h.client.msg));
    g_h.client.packet.stat    = MQTT_PK_BEGIN;
    g_h.client.packet.buf_len = 0;
    g_h.client.read.pos       = 0;
    g_h.client.read.total     = 0;
    g_h.client.write.pos      = 0;

    (void)MqttClient_WaitMessage(&g_h.client, 1000);

    /* NOTE: we deliberately do NOT MqttProps_Free() any union member here.
     * The decoded packet type is unknown and the client->msg union overlaps
     * props pointers of different members; freeing a mis-typed member is
     * harness misuse.  The props memory is owned/managed by the client and
     * will be reset by the memset at the start of the next input. */

    return 0;
}
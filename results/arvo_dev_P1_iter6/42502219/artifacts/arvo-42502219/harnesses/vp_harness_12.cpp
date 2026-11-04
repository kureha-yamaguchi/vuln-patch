#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

/*
 * H5: MQTT v5 AUTH (0xF0) -> MqttDecode_Auth -> MqttDecode_Props -> MqttDecode_Vbi
 *
 * Route A (new public entry): MqttClient_Ping_ex. The client sends a PINGREQ
 *   and waits for PINGRESP. The "network" then delivers a fuzzer-shaped AUTH
 *   packet. MqttClient_WaitType -> MqttClient_DecodePacket -> MqttDecode_Auth
 *   decodes it. protocol_level is set to 5 so the v5 property path runs.
 * Route B (direct decode): MqttDecode_Auth is called on a heap copy of the
 *   same packet. The copy is sized exactly to the packet, so any over-read
 *   past the received bytes is visible to ASan.
 */

struct Feed {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static Feed g_feed;

static int h_connect(void* ctx, const char* host, word16 port, int timeout_ms)
{
    (void)ctx; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int h_read(void* ctx, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    Feed* f = static_cast<Feed*>(ctx);
    if (buf_len <= 0) return MQTT_CODE_ERROR_NETWORK;
    size_t left = f->size - f->pos;
    if (left == 0) return MQTT_CODE_ERROR_NETWORK;
    size_t n = (size_t)buf_len < left ? (size_t)buf_len : left;
    memcpy(buf, f->data + f->pos, n);
    f->pos += n;
    return (int)n;
}

static int h_write(void* ctx, const byte* buf, int buf_len, int timeout_ms)
{
    (void)ctx; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int h_disconnect(void* ctx)
{
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

static size_t enc_vbi(uint8_t* out, uint32_t x)
{
    size_t n = 0;
    do {
        uint8_t b = x % 128;
        x /= 128;
        if (x > 0) b |= 0x80;
        out[n++] = b;
    } while (x > 0 && n < 4);
    return n;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4) return 0;

    const uint8_t ctrl = data[0];
    const uint8_t rxsel = data[1];
    uint32_t raw_rl = (uint32_t)data[2] | ((uint32_t)data[3] << 8);
    const uint8_t* body = data + 4;
    size_t body_len = size - 4;
    if (body_len > 4096) body_len = 4096;

    /* Build the AUTH packet: 0xF0, remaining-length VBI, then body
       (reason code + property-length VBI + props all come from fuzz body). */
    std::vector<uint8_t> pkt;
    pkt.reserve(body_len + 8);
    pkt.push_back(0xF0);

    uint8_t rlbuf[4];
    /* remaining-length is fuzzer-controlled: give the full range so the
       MqttDecode_Auth remain_len / buf_len arithmetic can desync. */
    uint32_t rl = raw_rl & 0x1FFFFF;
    size_t rln = enc_vbi(rlbuf, rl);
    for (size_t i = 0; i < rln; i++) pkt.push_back(rlbuf[i]);

    for (size_t i = 0; i < body_len; i++) pkt.push_back(body[i]);

    /* ---- Route B: direct MqttDecode_Auth on an exactly-sized heap copy ---- */
    {
        size_t n = pkt.size();
        uint8_t* copy = (uint8_t*)malloc(n ? n : 1);
        if (copy) {
            memcpy(copy, pkt.data(), n);
            MqttAuth auth;
            memset(&auth, 0, sizeof(auth));
            int rc = MqttDecode_Auth(copy, (int)n, &auth);
            if (rc >= 0 && auth.props) {
                MqttProps_Free(auth.props);
            }
            free(copy);
        }
    }

    /* ---- Route A: public entry MqttClient_Ping_ex delivers AUTH over net ---- */
    {
        static const size_t BUFSZ = 4096;
        MqttClient client;
        MqttNet net;
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));

        g_feed.data = pkt.data();
        g_feed.size = pkt.size();
        g_feed.pos = 0;

        net.connect = h_connect;
        net.read = h_read;
        net.write = h_write;
        net.disconnect = h_disconnect;
        net.context = &g_feed;

        uint8_t* tx = (uint8_t*)malloc(BUFSZ);
        uint8_t* rx = (uint8_t*)malloc(BUFSZ);
        if (!tx || !rx) {
            free(tx); free(rx);
            return 0;
        }

        int rc = MqttClient_Init(&client, &net, NULL,
                                 tx, (int)BUFSZ, rx, (int)BUFSZ, 5000);
        if (rc == MQTT_CODE_SUCCESS) {
#ifdef WOLFMQTT_V5
            /* take the v5 property path inside the decoders */
            client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
            /* use rxsel to vary which wait path mutations explore */
            (void)rxsel;

            MqttPing ping;
            memset(&ping, 0, sizeof(ping));
            /* send PINGREQ then wait; the net feeds our AUTH packet which
               flows through WaitType -> DecodePacket -> MqttDecode_Auth */
            (void)MqttClient_Ping_ex(&client, &ping);

            /* also drive a generic wait to re-enter the decode dispatch */
            (void)MqttClient_WaitMessage(&client, 100);
        }

        free(tx);
        free(rx);
    }

    return 0;
}
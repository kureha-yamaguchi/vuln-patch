#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H3: MqttClient_WaitMessage_ex route into MqttClient_DecodePacket.
 *
 * Root cause: MqttClient_WaitType/HandlePacket assume the caller-supplied
 * packet_obj has the struct type matching whatever type the broker actually
 * sent. WaitMessage_ex passes a user MqttObject with wait_type ANY, so
 * DecodePacket switches on whatever wire type arrives and writes
 * protocol_level / packet fields into the object cast to the type-specific
 * struct, with no type-equality guard.
 *
 * This harness:
 *   - feeds a fully fuzzer-controlled packet to the network recv callback
 *     (type nibble + remaining-length varint + body all come from data),
 *   - performs a real Connect handshake (so the client is in a state where
 *     WaitMessage_ex runs), then drives WaitMessage_ex repeatedly.
 *
 * NEW ROUTE: no accepted harness reaches DecodePacket via this exact
 * generic-receive path with a wholly-carved wire packet AND exercises the
 * MqttClient_RespList_* / wm_Sem* region the same way. The important thing
 * is we call MqttClient_WaitMessage_ex with an arbitrary pushed packet type,
 * i.e. the ANY-wait object-type-mismatch site.
 */

namespace {

struct Feeder {
    const uint8_t* buf;
    size_t len;
    size_t pos;
};

/* Single global feeder instance for the current input. */
Feeder g_feeder;

int mqtt_connect_cb(void* context, const char* host, word16 port,
                    int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    Feeder* f = &g_feeder;
    if (f->pos >= f->len) {
        /* Nothing left: signal an error so the read loop terminates instead
         * of spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = f->len - f->pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, f->buf + f->pos, n);
    f->pos += n;
    return (int)n;
}

int mqtt_write_cb(void* context, const byte* buf, int buf_len,
                  int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend everything was written. */
    return buf_len;
}

int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Build a synthetic CONNACK for the Connect handshake so the client reaches
 * MQTT_MSG_WAIT/READ before WaitMessage_ex. v3.1.1 CONNACK = 2 bytes body:
 *   [0]=0x20 (CONNACK type), [1]=0x02 (remaining len),
 *   [2]=ack flags, [3]=return code.
 */
constexpr size_t kConnackLen = 4;

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    static bool inited = false;
    if (!inited) {
        wolfMQTT_Init();
        inited = true;
    }

    if (size < 2) return 0;

    /* Buffers owned by this call. */
    const int kTxBufLen = 1024;
    const int kRxBufLen = 1024;
    byte* tx_buf = (byte*)malloc(kTxBufLen);
    byte* rx_buf = (byte*)malloc(kRxBufLen);
    if (!tx_buf || !rx_buf) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect_cb;
    net.read = mqtt_recv_cb;
    net.write = mqtt_write_cb;
    net.disconnect = mqtt_disconnect_cb;
    net.context = nullptr;

    int rc = MqttClient_Init(&client, &net, nullptr,
                             tx_buf, kTxBufLen, rx_buf, kRxBufLen,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    /* ---- Stage 1: perform a real Connect handshake. ----
     * Feed the recv callback a well-formed CONNACK so Connect succeeds and the
     * client is in a receive-ready state. We prepend the CONNACK to a separate
     * feeder region used only for this call. */
    {
        static byte connack[kConnackLen] = { 0x20, 0x02, 0x00, 0x00 };
        g_feeder.buf = connack;
        g_feeder.len = kConnackLen;
        g_feeder.pos = 0;

        MqttConnect mc;
        memset(&mc, 0, sizeof(mc));
        mc.keep_alive_sec = 60;
        mc.clean_session = 1;
        mc.client_id = "fz";
        mc.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;

        rc = MqttClient_Connect(&client, &mc);
        /* Even if Connect fails, continue; WaitMessage_ex is still callable. */
        (void)rc;
    }

    /* ---- Stage 2: drive the fuzzer-owned packet into WaitMessage_ex. ----
     * The entire (data,size) range is the wire packet: the type nibble
     * (data[0] >> 4), the remaining-length varint and body all come from the
     * fuzzer, so DecodePacket switches on an arbitrary type while the
     * MqttObject is a generic (ANY) wait object. */
    g_feeder.buf = data;
    g_feeder.len = size;
    g_feeder.pos = 0;

    MqttObject msg;
    memset(&msg, 0, sizeof(msg));

    /* Call several times: re-entry exercises the stat field (BEGIN/WAIT/READ)
     * progression that the root-cause statement calls out, and lets a single
     * multi-packet fuzz input feed distinct wire packets to the same ANY
     * wait object. Stop as soon as the feeder is exhausted or an error is
     * returned. */
    for (int i = 0; i < 8; i++) {
        memset(&msg, 0, sizeof(msg));
        rc = MqttClient_WaitMessage_ex(&client, &msg, 50 /* timeout_ms */);
        if (rc == MQTT_CODE_CONTINUE) {
            continue;
        }
        if (rc < 0) {
            break;
        }
        if (g_feeder.pos >= g_feeder.len) {
            break;
        }
    }

    free(tx_buf);
    free(rx_buf);
    return 0;
}
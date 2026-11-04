#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H5: MqttClient_WaitType packet_obj dispatch for arbitrary wait_type.
 *
 * Route: MqttClient_Ping_ex / MqttClient_Auth are public entry points that call
 * MqttClient_WaitType with a small, fixed-size packet_obj (MqttPing / MqttAuth)
 * and a wait_type that does NOT match the type byte on the wire. The actual
 * decoded packet_type comes straight from the attacker-controlled rx_buf, so
 * DecodePacket dispatches a per-type decoder of a *different, larger* packet type
 * into the small caller object — the same mismatch assumption as the original
 * Unsubscribe crash, reached through an entirely different public API.
 *
 * We feed the fuzz bytes verbatim into the network recv seam (same bytes->API
 * mapping as the reference harness: the client simply reads our bytes as the
 * server response), then drive Ping_ex and Auth so WaitType decodes whatever
 * type byte we chose into the small object.
 */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

/* recv callback: hand the fuzzer bytes to the client as the "server" stream. */
static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    FuzzState* st = &g_state;
    if (buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (st->pos >= st->size) {
        /* no more data -> signal network error so the client stops waiting */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = st->size - st->pos;
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, st->data + st->pos, n);
    st->pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend everything was written so the client proceeds to the wait */
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    /* Carve a couple of controlling selector bytes, give libFuzzer the full
     * range of them (no clamping to "safe" values). */
    uint8_t selector = data[0];
    uint8_t proto_level = data[1];

    /* The rest of the input is the "server" byte stream the client will read
     * as its ack response. Pass it to the recv seam verbatim (no re-encoding,
     * no length prefix) exactly like the reference harness. */
    const uint8_t* stream = data + 2;
    size_t stream_size = size - 2;

    g_state.data = stream;
    g_state.size = stream_size;
    g_state.pos = 0;

    /* Allocate rx/tx buffers on the heap so ASAN can see per-object overflow. */
    const int rx_buf_len = 1024;
    const int tx_buf_len = 1024;
    byte* rx_buf = (byte*)malloc(rx_buf_len);
    byte* tx_buf = (byte*)malloc(tx_buf_len);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, rx_buf_len);
    memset(tx_buf, 0, tx_buf_len);

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = nullptr;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    int rc = MqttClient_Init(&client, &net, /*msgCb*/ nullptr,
                             tx_buf, tx_buf_len, rx_buf, rx_buf_len,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* attacker-chosen protocol level feeds the V5 property parsing path */
    client.protocol_level = proto_level;
#else
    (void)proto_level;
#endif

    /* Route selection: drive the input through Ping_ex and/or Auth so that
     * MqttClient_WaitType decodes a wire packet whose type byte differs from
     * the expected ack type into a small, fixed-size packet_obj. This is the
     * H5 mismatch: packet_obj sized for PING/AUTH, decoded as whatever type
     * the wire bytes name. */
    const int which = selector % 3;

    if (which == 0 || which == 2) {
        /* PING path: packet_obj is a small MqttPing. */
        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        /* MqttClient_Ping_ex: encodes a ping (consumed by fuzz_write), then
         * waits for PING_RESP via MqttClient_WaitType(&ping, ...). Our stream
         * supplies an attacker-typed response that DecodePacket dispatches. */
        (void)MqttClient_Ping_ex(&client, &ping);
    }

    if (which == 1 || which == 2) {
        /* Re-arm the stream for a second drive via the AUTH path. */
        g_state.pos = 0;

#ifdef WOLFMQTT_V5
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        /* reason code is attacker-influenced; leave property pointers null */
        auth.reason_code = (byte)selector;
        auth.props = nullptr;
        /* MqttClient_Auth: encodes auth, then waits for AUTH via WaitType with
         * the small MqttAuth packet_obj; the wire type byte can name a larger
         * packet type and overflow the AUTH object. */
        (void)MqttClient_Auth(&client, &auth);
#endif
    }

    MqttClient_DeInit(&client);
    free(rx_buf);
    free(tx_buf);
    return 0;
}
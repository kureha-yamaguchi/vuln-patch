#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

#ifndef MAX_BUFFER_SIZE
#define MAX_BUFFER_SIZE 1024
#endif

namespace {

struct FeedCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int my_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int my_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FeedCtx* ctx = static_cast<FeedCtx*>(context);
    if (ctx == nullptr || buf == nullptr || buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;
    size_t remain = ctx->size - ctx->pos;
    if (remain == 0)
        return MQTT_CODE_ERROR_NETWORK;
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, ctx->data + ctx->pos, n);
    ctx->pos += n;
    return (int)n;
}

static int my_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

static int my_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

static int msg_cb(MqttClient* client, MqttMessage* msg, byte msg_new, byte msg_done) {
    (void)client; (void)msg; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

// Run one decode pass over a given byte stream through the public WaitMessage API.
static void run_once(const uint8_t* bytes, size_t len) {
    if (len == 0) return;

    static byte tx_buf[MAX_BUFFER_SIZE];
    static byte rx_buf[MAX_BUFFER_SIZE];

    MqttClient client;
    MqttNet net;
    FeedCtx ctx;

    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));
    memset(tx_buf, 0, sizeof(tx_buf));
    memset(rx_buf, 0, sizeof(rx_buf));

    ctx.data = bytes;
    ctx.size = len;
    ctx.pos = 0;

    net.connect = my_connect;
    net.read = my_recv;
    net.write = my_write;
    net.disconnect = my_disconnect;
    net.context = &ctx;

    int rc = MqttClient_Init(&client, &net, msg_cb,
                             tx_buf, (int)sizeof(tx_buf),
                             rx_buf, (int)sizeof(rx_buf),
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return;

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    try {
        MqttClient_WaitMessage(&client, 1000);
    } catch (...) {
        return;
    }
    // Do not call any teardown that frees property lists; leave client to die.
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0)
        return 0;
    if (size > MAX_BUFFER_SIZE - 8)
        size = MAX_BUFFER_SIZE - 8;

    // ---- ANCHOR ----
    // Feed the fuzz bytes verbatim as the socket stream, exactly as the
    // reference harness's recv callback delivers (data,size) to the API.
    // This preserves the PoC's byte-to-API mapping (0x40 DISCONNECT path).
    run_once(data, size);

    // ---- EXPLORE: H2 MqttDecode_ConnectAck ----
    // Build a CONNACK (type 0x20) container and splice the fuzz bytes into
    // the variable-header/property region so the decoder dispatches to
    // MqttDecode_ConnectAck -> MqttDecode_Props -> MqttDecode_Vbi.
    //
    // CONNACK layout:
    //   [0] = 0x20 (CONNACK fixed header, flags 0)
    //   [1] = remaining length (VBI, single byte here)
    //   [2] = connack acknowledge flags (session present bit)
    //   [3] = reason code
    //   [4..] = props_len VBI + property bytes  (fuzzer-owned)
    {
        std::vector<uint8_t> buf;
        buf.reserve(size + 8);

        // Carve the connack flags and reason from the fuzz input so the
        // fuzzer owns them; the remainder is the property section.
        uint8_t flags = (size > 0) ? data[0] : 0;
        uint8_t reason = (size > 1) ? data[1] : 0;
        const uint8_t* props = data + ((size >= 2) ? 2 : size);
        size_t props_len = (size >= 2) ? (size - 2) : 0;

        // body = flags, reason, props... (props includes fuzzer-owned
        // props_len VBI + property identifiers/data)
        size_t body_len = 2 + props_len;
        if (body_len > 125) {
            body_len = 125;
            if (props_len > 123) props_len = 123;
        }

        buf.push_back(0x20);                 // CONNACK
        buf.push_back((uint8_t)body_len);    // remaining length (single-byte VBI)
        buf.push_back(flags);                // acknowledge flags
        buf.push_back(reason);               // reason code
        for (size_t i = 0; i < props_len; i++)
            buf.push_back(props[i]);

        run_once(buf.data(), buf.size());
    }

    return 0;
}
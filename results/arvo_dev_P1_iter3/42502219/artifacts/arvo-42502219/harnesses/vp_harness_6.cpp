#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------------------------------------------------------------------ */
/* Feed state: the raw fuzz bytes are streamed into the client's recv  */
/* callback exactly like the reference harness streams the rx buffer.  */
/* ------------------------------------------------------------------ */
namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FeedState g_feed;

int fuzz_connect(void* /*context*/, const char* /*host*/, word16 /*port*/,
                 int /*timeout_ms*/) {
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* /*context*/, byte* buf, int buf_len, int /*timeout_ms*/) {
    if (buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = g_feed.size - g_feed.pos;
    if (remain == 0) {
        /* No more bytes to feed; signal an error so read loops terminate. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) {
        n = remain;
    }
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

int fuzz_write(void* /*context*/, const byte* /*buf*/, int buf_len,
               int /*timeout_ms*/) {
    return buf_len;
}

int fuzz_disconnect(void* /*context*/) {
    return MQTT_CODE_SUCCESS;
}

int fuzz_msg_cb(MqttClient* /*client*/, MqttMessage* /*message*/,
                byte /*msg_new*/, byte /*msg_done*/) {
    return MQTT_CODE_SUCCESS;
}

/* Run one decode pass over the supplied bytes via the public wait API.   */
/* first_byte_override: if >= 0, replace rx_buf[0] (the MQTT fixed-header  */
/* type/flags byte) so mutations can be steered toward AUTH (0xF0) etc.   */
void RunOnce(const uint8_t* data, size_t size, int first_byte_override) {
    if (size == 0) {
        return;
    }

    std::vector<uint8_t> buf(data, data + size);
    if (first_byte_override >= 0) {
        buf[0] = (uint8_t)first_byte_override;
    }

    g_feed.data = buf.data();
    g_feed.size = buf.size();
    g_feed.pos  = 0;

    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &client;

    /* rx/tx buffers sized generously relative to the fuzz input so the
       decoders operate on a heap buffer whose bounds the overrun crosses. */
    const int kBufLen = 256;
    std::vector<uint8_t> tx_buf(kBufLen);
    std::vector<uint8_t> rx_buf(kBufLen);

    int rc = MqttClient_Init(&client, &net, fuzz_msg_cb,
                             tx_buf.data(), kBufLen,
                             rx_buf.data(), kBufLen,
                             1000 /*cmd_timeout_ms*/);
    if (rc != MQTT_CODE_SUCCESS) {
        return;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Drive WaitMessage: Read -> DecodePacket -> (Disconnect/Auth/...) ->
       MqttDecode_Props -> MqttDecode_Vbi, the crash call chain. */
    (void)MqttClient_WaitMessage(&client, 1000);
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0) {
        return 0;
    }

    /* ---- ANCHOR ----
       Feed the fuzz bytes to the exact same decode path the reference
       harness uses for the recorded PoC: raw bytes streamed through the
       recv callback, no length prefix, no re-encoding. The PoC's first
       byte (0x40 -> DISCONNECT) drives the original crash site. */
    RunOnce(data, size, -1);

    /* ---- EXPLORE H2: MqttDecode_Auth ----
       The AUTH packet type (fixed-header 0xF0) reaches MqttDecode_Auth,
       which performs the identical props_len / MqttDecode_Props /
       MqttDecode_Vbi arithmetic with no per-field bound re-check. Force
       the fixed-header type byte to AUTH so the same bytes that fill the
       properties block overrun the rx buffer along this sibling path. */
    RunOnce(data, size, 0xF0);

    /* ---- EXPLORE H3/H4/H5: other props-bearing packet types ----
       Reuse the same remaining-length / props arithmetic through other
       dispatch targets so mutations can probe each sibling site. */
    RunOnce(data, size, 0x20); /* CONNECT_ACK */
    RunOnce(data, size, 0x30); /* PUBLISH     */
    RunOnce(data, size, 0x90); /* SUBSCRIBE_ACK   */
    RunOnce(data, size, 0xB0); /* UNSUBSCRIBE_ACK */

    return 0;
}
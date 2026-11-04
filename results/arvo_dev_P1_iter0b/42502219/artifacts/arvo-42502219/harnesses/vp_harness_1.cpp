#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in MqttDecode_Vbi,
 * reached through MqttDecode_Props -> MqttDecode_Disconnect ->
 * MqttClient_DecodePacket -> MqttClient_WaitType -> MqttClient_WaitMessage.
 *
 * Root cause: MqttDecode_Props advances `buf`/`prop_len` by amounts obtained
 * from sub-decoders (MqttDecode_Num/Int/String/Vbi/Binary) WITHOUT re-checking
 * that `buf` still lies within [pbuf, pbuf+buf_len). The `buf_len` passed to the
 * inner MqttDecode_Vbi is computed as (buf_len - (buf - pbuf)) as a word32; once
 * `buf` has run past the end, that subtraction underflows into a huge value, so
 * the length guard inside MqttDecode_Vbi never fires and it reads out of bounds.
 *
 * The recorded PoC drives this via a DISCONNECT packet. We keep the reference
 * harness's bytes->API mapping: the fuzz input IS the raw network byte stream
 * that MqttPacket_Read hands to the decoder. We feed it through the real public
 * MqttClient_WaitMessage path (same chain as the crash stack), and also explore
 * sibling entry points (Ping/Auth/Unsubscribe) which reach MqttClient_WaitType
 * -> MqttClient_DecodePacket -> the same property decoder for other packet types.
 */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FuzzState g_state;

/* recv callback: feed the fuzz bytes to the client's read path. */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = g_state.size - g_state.off;
    if (remain == 0) {
        /* nothing left: signal error so the read loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_state.data + g_state.off, n);
    g_state.off += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len; /* pretend we wrote everything */
}

static int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a minimal MQTT header to get anywhere. */
    if (size < 2) {
        return 0;
    }

    /* Buffers mirror the reference harness's Initialize()-allocated rx/tx. */
    const int kBufLen = 2048;
    byte* tx_buf = (byte*)malloc(kBufLen);
    byte* rx_buf = (byte*)malloc(kBufLen);
    if (!tx_buf || !rx_buf) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &client;

    int rc = MqttClient_Init(&client, &net, /*msg_cb*/ NULL,
                             tx_buf, kBufLen, rx_buf, kBufLen,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Property decoding (MqttDecode_Props, where the root cause lives) is only
     * exercised under MQTT v5. Force the protocol level so the decode path
     * parses the property block. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Reset the byte feeder. The whole fuzz input is the inbound packet stream,
     * exactly as the recorded PoC was shaped for MqttPacket_Read. */
    g_state.data = data;
    g_state.size = size;
    g_state.off = 0;

    /* ANCHOR: the exact crash path. MqttClient_WaitMessage ->
     * WaitMessage_ex -> WaitType -> DecodePacket -> (type-dispatched decode,
     * incl. MqttDecode_Disconnect) -> MqttDecode_Props -> MqttDecode_Vbi. */
    (void)MqttClient_WaitMessage(&client, /*timeout_ms*/ 0);

    /* EXPLORE 1: re-drive the same client state again from the remaining bytes.
     * Re-entrant use can leave the message state machine mid-way, exercising
     * MQTT_MSG_READ / READ_PAYLOAD re-entry into DecodePacket. */
    if (g_state.off < g_state.size) {
        /* reset message stat so WaitType restarts cleanly from BEGIN */
        memset(&client.msg, 0, sizeof(client.msg));
        (void)MqttClient_WaitMessage(&client, 0);
    }

    /* EXPLORE 2: sibling entry points that funnel into MqttClient_WaitType and
     * therefore MqttClient_DecodePacket + MqttDecode_Props for other packet
     * types (PublishResp, SubscribeAck, UnsubscribeAck, Auth, ConnectAck...).
     * These reach MqttDecode_Vbi via the same unchecked buf/prop_len advance. */
    g_state.off = 0;
    memset(&client.msg, 0, sizeof(client.msg));

#ifdef WOLFMQTT_V5
    {
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        /* Auth waits for an AUTH packet and decodes its properties. */
        (void)MqttClient_Auth(&client, &auth);
    }
#endif

    g_state.off = 0;
    memset(&client.msg, 0, sizeof(client.msg));
    {
        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        (void)MqttClient_Ping_ex(&client, &ping);
    }

    g_state.off = 0;
    memset(&client.msg, 0, sizeof(client.msg));
    {
        /* Unsubscribe: encode path writes to tx (benign), then waits for an
         * UNSUBSCRIBE_ACK whose property block runs the same decoder. */
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));
        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = "a";
        unsub.topic_count = 1;
        unsub.topics = &topic;
        unsub.packet_id = 1;
        (void)MqttClient_Unsubscribe(&client, &unsub);
    }

    /* Clean up any property lists the decoders may have allocated onto msg. */
#ifdef WOLFMQTT_V5
    /* MqttClient structures own their props; teardown via Deinit is enough in
     * most builds, but free explicitly where the API exposes it. */
#endif

    MqttClient_DeInit(&client);

    free(tx_buf);
    free(rx_buf);
    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* A simple in-memory recv-stream harness that drives the PUBLISH decode
 * branch (H3) via MqttClient_Publish_ex / MqttClient_WaitMessage_ex.
 *
 * The fuzz bytes become the server->client receive stream. The library's
 * MqttPacket_Read pulls bytes from our recv callback, decodes the fixed
 * header, and dispatches to MqttDecode_Publish. We feed a PUBLISH packet
 * type nibble up front and let the fuzzer own the remaining-length VBI,
 * topic-length and payload fields.
 */

namespace {

struct FuzzCtx {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzCtx g_ctx;

static int net_connect(void* context, const char* host, word16 port,
                       int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int net_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = (g_ctx.pos < g_ctx.size) ? (g_ctx.size - g_ctx.pos) : 0;
    if (avail == 0) {
        /* no more data -> emulate network error to terminate the read */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_ctx.data + g_ctx.pos, n);
    g_ctx.pos += n;
    return (int)n;
}

static int net_write(void* context, const byte* buf, int buf_len,
                     int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend all bytes written */
    return buf_len;
}

static int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    /* Build a receive stream in the harness. First byte of the stream is a
     * PUBLISH fixed-header type/flags nibble; splice the fuzz bytes in after
     * so the library takes the PUBLISH decode branch. We give the fuzzer the
     * controlling length fields (remaining-length VBI, topic length) unclamped
     * as the tail of the stream. */
    std::string stream;
    try {
        /* PUBLISH = type 3 (0x30). Carry QoS/dup/retain flags from fuzz byte 0
         * so the fuzzer can steer QoS-dependent handling, but keep the upper
         * nibble pinned to PUBLISH. */
        byte flags = (byte)(data[0] & 0x0F);
        byte hdr = (byte)(0x30 | flags);
        stream.push_back((char)hdr);
        /* append the rest of the fuzz input verbatim as the remaining-length
         * VBI + payload, which is where the controlled length fields live */
        stream.append(reinterpret_cast<const char*>(data + 1), size - 1);
    } catch (...) {
        return 0;
    }

    g_ctx.data = reinterpret_cast<const uint8_t*>(stream.data());
    g_ctx.size = stream.size();
    g_ctx.pos = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = net_connect;
    net.read = net_recv;
    net.write = net_write;
    net.disconnect = net_disconnect;
    net.context = &g_ctx;

    static const int kTxLen = 1024;
    static const int kRxLen = 1024;
    byte* tx_buf = (byte*)malloc(kTxLen);
    byte* rx_buf = (byte*)malloc(kRxLen);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc;
    try {
        rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, kTxLen, rx_buf, kRxLen,
                             1000 /* cmd_timeout_ms */);
    } catch (...) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Route H3: drive the PUBLISH decode branch.
     * MqttClient_Publish_ex -> MqttClient_WaitType -> MqttClient_HandlePacket
     * -> MqttClient_DecodePacket -> MqttDecode_Publish.
     *
     * We stage the publish object in WAIT state so WaitType proceeds directly
     * to reading/decoding our fuzzed receive stream rather than first
     * encoding/sending. */
    MqttPublish publish;
    memset(&publish, 0, sizeof(publish));
    publish.stat = MQTT_MSG_WAIT;
    publish.qos = MQTT_QOS_1;
    publish.packet_id = 1;
    publish.topic_name = "a";
    publish.topic_name_len = 1;
#ifdef WOLFMQTT_V5
    publish.protocol_level = client.protocol_level;
#endif

    try {
        rc = MqttClient_Publish_ex(&client, &publish, NULL);
        (void)rc;
    } catch (...) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Release any properties the decode may have allocated */
    try {
        if (publish.props != NULL) {
            MqttClient_PropsFree(publish.props);
        }
    } catch (...) { }
#endif

    free(tx_buf);
    free(rx_buf);
    return 0;
}
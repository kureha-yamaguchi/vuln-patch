#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Per-input feed state: the PoC bytes drive the recv callback ---- */
namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FeedState g_feed;

int mqtt_connect_cb(void* context, const char* host, word16 port,
                    int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

/* Feed the fuzz bytes to the client exactly as raw socket input.
 * This mirrors the reference harness mapping: the raw (data,size) stream
 * IS the MQTT packet stream handed to MqttPacket_Read via the socket layer. */
int mqtt_recv_cb(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t remain = g_feed.size - g_feed.pos;
    if (remain == 0) {
        /* No more bytes: signal timeout/EOF so the read loop terminates. */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_feed.data + g_feed.pos, n);
    g_feed.pos += n;
    return (int)n;
}

int mqtt_write_cb(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    return buf_len;
}

int mqtt_disconnect_cb(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Client / net / buffers held static so we initialise the library once. */
bool g_inited = false;
MqttClient g_client;
MqttNet    g_net;

/* rx/tx buffers owned by the library view; sized once. */
constexpr int kBufSize = 1024;
byte g_tx_buf[kBufSize];
byte g_rx_buf[kBufSize];

MqttObject g_msg;

bool EnsureInit() {
    if (g_inited) return true;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = mqtt_connect_cb;
    g_net.read       = mqtt_recv_cb;
    g_net.write      = mqtt_write_cb;
    g_net.disconnect = mqtt_disconnect_cb;
    g_net.context    = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net, nullptr,
                             g_tx_buf, kBufSize,
                             g_rx_buf, kBufSize,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

#ifdef WOLFMQTT_V5
    /* Force MQTT v5 so property decode paths are taken. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_inited = true;
    return true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) {
        return 0;
    }
    if (!EnsureInit()) {
        return 0;
    }

    /* Reset per-input read/parse state so each run starts clean.
     * We re-zero the message object and the client's packet/read bookkeeping
     * without freeing anything the library still owns. */
    memset(&g_msg, 0, sizeof(g_msg));

    /* Reset the client's internal parse progress for a fresh packet read.
     * These are the documented state fields consulted by WaitType / PacketRead.
     * We only touch scalar state; buffers remain owned by the library. */
    g_client.packet.stat = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.packet.header_len = 0;
    g_client.packet.remain_len = 0;

    /* Point the feeder at the fuzz bytes. This is the anchored mapping:
     * the raw (data,size) stream is delivered verbatim through the recv
     * callback into client->rx_buf, exactly how the reference harness drives
     * MqttClient_WaitMessage -> WaitType -> MqttPacket_Read -> MqttDecode_Vbi. */
    g_feed.data = data;
    g_feed.size = size;
    g_feed.pos  = 0;

    /* H7 route: drive the fixed-header VBI parse inside MqttPacket_Read.
     * The first byte is the packet type/flags (fuzzer owns it), followed by
     * the remaining-length VBI whose continuation bits the fuzzer controls;
     * MqttPacket_Read calls MqttDecode_Vbi on client->rx_buf with buf_len as
     * the only guard. We call the public WaitMessage entry so the whole
     * WaitType/DecodePacket machinery runs on this input. */
    (void)MqttClient_WaitMessage(&g_client, 100 /* timeout_ms */);

    /* Explore: re-drive the same bytes through MqttPacket_Read directly as a
     * second, distinct route into MqttDecode_Vbi's fixed-header parse,
     * independent of the WaitType state machine. Reset feeder and parse state
     * first so this is a real second parse rather than a continuation. */
    g_feed.pos = 0;
    g_client.packet.stat = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.packet.header_len = 0;
    g_client.packet.remain_len = 0;

    (void)MqttPacket_Read(&g_client, g_client.rx_buf, g_client.rx_buf_len,
                          100 /* timeout_ms */);

    /* Free any properties the decode may have attached to the message object
     * so repeated runs do not leak into the library's view. */
#ifdef WOLFMQTT_V5
    if (g_msg.disconnect.props != nullptr) {
        MqttProps_Free(g_msg.disconnect.props);
        g_msg.disconnect.props = nullptr;
    }
#endif

    return 0;
}
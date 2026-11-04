#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Feeder state: the fuzz bytes are served to the library's recv callback
 * which fills client->rx_buf, after which MqttClient_DecodePacket runs. */
struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int fuzz_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    FeedState* fs = static_cast<FeedState*>(context);
    if (fs == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = (fs->pos < fs->size) ? (fs->size - fs->pos) : 0;
    if (remain == 0) {
        /* Nothing left: signal an error so the read loop terminates
         * instead of spinning. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    int n = buf_len;
    if ((size_t)n > remain) n = (int)remain;
    memcpy(buf, fs->data + fs->pos, (size_t)n);
    fs->pos += (size_t)n;
    return n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend we wrote everything; nothing goes on the wire. */
    return buf_len;
}

static int fuzz_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Persistent library-owned buffers, allocated once. */
static bool g_inited = false;
static MqttClient g_client;
static MqttNet g_net;
static byte* g_tx_buf = nullptr;
static byte* g_rx_buf = nullptr;
static const int kBufLen = 1024;

/* message callback (publish payload etc.) — required by MqttClient_Init */
static int fuzz_msg_cb(MqttClient* client, MqttMessage* message,
                       byte msg_new, byte msg_done) {
    (void)client; (void)message; (void)msg_new; (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

static bool EnsureInit(void) {
    if (g_inited) return true;

    g_tx_buf = (byte*)malloc(kBufLen);
    g_rx_buf = (byte*)malloc(kBufLen);
    if (g_tx_buf == nullptr || g_rx_buf == nullptr) {
        return false;
    }

    memset(&g_net, 0, sizeof(g_net));
    g_net.connect = fuzz_connect;
    g_net.read = fuzz_recv;
    g_net.write = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context = nullptr; /* set per-input */

    int rc = MqttClient_Init(&g_client, &g_net, fuzz_msg_cb,
                             g_tx_buf, kBufLen,
                             g_rx_buf, kBufLen,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return false;
    }

    g_inited = true;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a fixed header byte plus some remaining-length data. */
    if (size < 2) {
        return 0;
    }

    if (!EnsureInit()) {
        return 0;
    }

    /* Build the PUBACK/PUBREC/PUBREL/PUBCOMP container in-harness so the
     * library takes the MqttDecode_PublishResp branch. The MQTT fixed
     * header high nibble selects the packet type:
     *   0x40 = PUBLISH_ACK, 0x50 = PUBLISH_REC,
     *   0x60 = PUBLISH_REL, 0x70 = PUBLISH_COMP
     * We derive the choice from the first fuzz byte and splice the rest of
     * the fuzz bytes directly after it, so the fuzzer owns the
     * remaining-length VBI, packet id, reason code, props_len VBI and all
     * property bytes — exactly the fields named as controlling the root
     * cause. We do NOT clamp those downstream fields. */

    /* Assemble the packet into a heap buffer sized exactly to the input so
     * ASAN can catch any read past the true end — the whole point of this
     * sibling probe. */
    size_t pkt_len = size;
    uint8_t* pkt = (uint8_t*)malloc(pkt_len);
    if (pkt == nullptr) {
        return 0;
    }
    memcpy(pkt, data, size);

    /* Force the fixed-header high nibble to one of the PublishResp types,
     * letting the low 2 bits of the original byte pick which. */
    static const uint8_t kRespType[4] = {
        MQTT_PACKET_TYPE_PUBLISH_ACK  << 4,
        MQTT_PACKET_TYPE_PUBLISH_REC  << 4,
        MQTT_PACKET_TYPE_PUBLISH_REL  << 4,
        MQTT_PACKET_TYPE_PUBLISH_COMP << 4,
    };
    pkt[0] = (uint8_t)(kRespType[data[0] & 0x03] | (data[0] & 0x0F));

    /* Point the recv feeder at the assembled packet. */
    FeedState fs;
    fs.data = pkt;
    fs.size = pkt_len;
    fs.pos  = 0;
    g_net.context = &fs;
    g_client.net = &g_net;

    /* The PublishResp property path is only decoded for MQTT v5. Select the
     * protocol level so DecodePacket -> MqttDecode_PublishResp decodes the
     * props block that routes into MqttDecode_Props -> MqttDecode_Vbi. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* Reset the per-message parse state so WaitType starts at MQTT_MSG_BEGIN
     * and performs a fresh read+decode of our crafted packet. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    g_client.packet.stat = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.read.pos = 0;
    g_client.read.total = 0;

    /* Drive the public API all the way into the decode region. */
    (void)MqttClient_WaitMessage(&g_client, 0 /* timeout ms */);

    /* Release any properties the decode may have allocated onto msg so we
     * don't leak between inputs. The union members share the props head
     * position; free via the resp view. */
    if (g_client.msg.publish_resp.props != nullptr) {
        MqttProps_Free(g_client.msg.publish_resp.props);
        g_client.msg.publish_resp.props = nullptr;
    }

    free(pkt);
    return 0;
}
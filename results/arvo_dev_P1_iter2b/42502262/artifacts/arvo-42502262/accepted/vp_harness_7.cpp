#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* Feed fuzzer bytes into the client's recv callback so that the rx buffer
 * is filled directly from the PoC, matching the reference harness's
 * bytes->API mapping (raw bytes, no re-encoding, no length prefix). */
namespace {

struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FeedState* fs = static_cast<FeedState*>(context);
    if (fs == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = (fs->pos < fs->size) ? (fs->size - fs->pos) : 0;
    if (avail == 0) {
        /* No more data: signal error to stop the read loop */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, fs->data + fs->pos, n);
    fs->pos += n;
    return (int)n;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend we wrote everything so encode/write paths succeed. */
    return buf_len;
}

int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least a couple control bytes plus payload. */
    if (size < 4) {
        return 0;
    }

    /* Carve control bytes from the front, keep the remainder as the
     * network payload the recv callback streams into rx_buf. This keeps
     * the PoC's bytes largely intact as the packet stream. */
    const uint8_t ctl0 = data[0];
    const uint8_t ctl1 = data[1];

    const uint8_t* payload = data + 2;
    size_t payload_size = size - 2;

    FeedState fs;
    fs.data = payload;
    fs.size = payload_size;
    fs.pos = 0;

    /* Allocate buffers. Deliberately vary the rx buffer size (small / odd),
     * which is exactly the dimension the decode-path overflow depends on:
     * MqttClient_DecodePacket/MqttDecode_* write into rx_buf based on the
     * remaining-length field parsed from the stream, not on the real
     * allocation size. A short rx_buf exercises that same root cause along
     * the MqttClient_WaitMessage_ex route. */
    size_t rx_size = 32 + (size_t)ctl0;      /* 32..287 */
    size_t tx_size = 256 + (size_t)ctl1;     /* 256..511 */

    byte* rx_buf = (byte*)malloc(rx_size);
    byte* tx_buf = (byte*)malloc(tx_size);
    if (rx_buf == nullptr || tx_buf == nullptr) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, rx_size);
    memset(tx_buf, 0, tx_size);

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = fuzz_connect;
    net.read = fuzz_recv;
    net.write = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context = &fs;

    int rc = MqttClient_Init(&client, &net,
                             /* msg_cb */ NULL,
                             tx_buf, (int)tx_size,
                             rx_buf, (int)rx_size,
                             /* cmd_timeout_ms */ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
#endif

    /* NEW ROUTE: drive the decode region through MqttClient_WaitMessage_ex,
     * which enters MqttClient_WaitType -> MqttClient_HandlePacket ->
     * MqttClient_DecodePacket with a message object large enough to hold
     * any packet type, so the type byte carved from the stream selects the
     * decode branch. This is the WaitMessage path, not the Unsubscribe path
     * the original crash used. */
    MqttObject msg;
    memset(&msg, 0, sizeof(msg));

    rc = MqttClient_WaitMessage_ex(&client, &msg, 1000);

    /* Pull uncovered helpers into coverage using the real return code
     * and any decoded properties, exactly how the client code would. */
    const char* rcStr = MqttClient_ReturnCodeToString(rc);
    if (rcStr != NULL) {
        /* force use so it isn't optimized away */
        volatile char sink = rcStr[0];
        (void)sink;
    }

    /* Exercise the type-description helper over the message's packet type
     * (whatever the decode path parsed into it). */
    {
        const char* td = MqttPacket_TypeDesc(
            (MqttPacketType)MQTT_PACKET_TYPE_GET(((MqttPacket*)rx_buf)->type_flags));
        if (td != NULL) {
            volatile char sink = td[0];
            (void)sink;
        }
    }

#ifdef WOLFMQTT_V5
    /* If a decode produced properties on any of the response substructs,
     * free them through the public props-free path (uncovered helper). */
    if (msg.connect_ack.props != NULL) {
        MqttClient_PropsFree(msg.connect_ack.props);
        msg.connect_ack.props = NULL;
    }
    if (msg.publish.props != NULL) {
        MqttClient_PropsFree(msg.publish.props);
        msg.publish.props = NULL;
    }
    if (msg.publish_resp.props != NULL) {
        MqttProps_Free(msg.publish_resp.props);
        msg.publish_resp.props = NULL;
    }
    if (msg.auth.props != NULL) {
        MqttClient_PropsFree(msg.auth.props);
        msg.auth.props = NULL;
    }
    if (msg.disconnect.props != NULL) {
        MqttClient_PropsFree(msg.disconnect.props);
        msg.disconnect.props = NULL;
    }
#endif

    MqttClient_DeInit(&client);

    free(rx_buf);
    free(tx_buf);
    return 0;
}
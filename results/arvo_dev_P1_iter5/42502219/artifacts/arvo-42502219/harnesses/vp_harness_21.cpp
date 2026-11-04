#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* -----------------------------------------------------------------------
 * Route: MqttClient_Unsubscribe -> MqttClient_WaitType -> MqttClient_DecodePacket
 *        -> MqttDecode_UnsubscribeAck -> MqttDecode_Props -> MqttDecode_Vbi
 *
 * H6: MQTT v5 UNSUBACK with a properties block whose props_len / property
 * payload lengths exceed the real buffer, so MqttDecode_Props hands a
 * wrapped (huge) buf_len to MqttDecode_Vbi.
 *
 * We drive the library through the PUBLIC API MqttClient_Unsubscribe, which
 * sends an UNSUBSCRIBE and then waits for an UNSUBACK. Our fuzz-controlled
 * bytes become the "received" UNSUBACK packet via the recv callback. The raw
 * (data,size) buffer is fed to the parser the same way the reference harness
 * feeds its network input (as the rx stream), so the recorded PoC remains a
 * valid seed.
 * --------------------------------------------------------------------- */

#define RX_BUF_SZ 1024
#define TX_BUF_SZ 1024

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t         size;
    size_t         pos;
};

FuzzState g_fs;

MqttClient g_client;
MqttNet    g_net;

byte g_tx_buf[TX_BUF_SZ];
byte g_rx_buf[RX_BUF_SZ];

bool g_inited = false;

/* recv: hand the fuzz bytes to the library as the incoming packet stream */
int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;

    if (buf_len <= 0)
        return MQTT_CODE_ERROR_NETWORK;

    size_t remaining = (g_fs.pos < g_fs.size) ? (g_fs.size - g_fs.pos) : 0;
    if (remaining == 0) {
        /* No more data: signal error so the wait loop terminates. */
        return MQTT_CODE_ERROR_NETWORK;
    }

    size_t n = (size_t)buf_len;
    if (n > remaining)
        n = remaining;

    memcpy(buf, g_fs.data + g_fs.pos, n);
    g_fs.pos += n;
    return (int)n;
}

/* write: swallow outgoing bytes (the UNSUBSCRIBE we send) */
int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len;
}

int fuzz_connect(void* context, const char* host, word16 port, int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

void ensure_init()
{
    if (g_inited)
        return;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = fuzz_connect;
    g_net.read       = fuzz_recv;
    g_net.write      = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context    = nullptr;

    MqttClient_Init(&g_client, &g_net, nullptr,
                    g_tx_buf, TX_BUF_SZ,
                    g_rx_buf, RX_BUF_SZ,
                    1000 /* cmd_timeout_ms */);

#ifdef WOLFMQTT_V5
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_inited = true;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
        return 0;

    ensure_init();

    /* Reset per-input receive stream state. */
    g_fs.data = data;
    g_fs.size = size;
    g_fs.pos  = 0;

    /* Reset parser/packet machinery so each input starts clean. The library
     * owns the buffers; we only reset bookkeeping it reads at entry. */
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    g_client.packet.stat   = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.read.pos = 0;
    g_client.read.len = 0;

    /* Build an UNSUBSCRIBE request. MqttClient_Unsubscribe encodes and sends
     * it (via fuzz_write, discarded), then waits for the UNSUBACK which we
     * supply through fuzz_recv from the fuzz bytes. The fuzz bytes are the
     * rx stream verbatim, so the recorded PoC stays a valid seed; only the
     * packet-type dispatch differs from the DISCONNECT route. */
    MqttUnsubscribe unsub;
    memset(&unsub, 0, sizeof(unsub));

    MqttTopic topic;
    memset(&topic, 0, sizeof(topic));
    topic.topic_filter = "a";
    topic.qos          = MQTT_QOS_0;

    unsub.packet_id    = 1;
    unsub.topic_count  = 1;
    unsub.topics       = &topic;

    /* Public entry point not called by any accepted harness. This drives the
     * UNSUBACK decode path (MqttDecode_UnsubscribeAck -> Props -> Vbi). */
    (void)MqttClient_Unsubscribe(&g_client, &unsub);

    /* Also exercise a direct WaitMessage pass over any remaining rx bytes,
     * letting DecodePacket route by packet type from the stream. */
    g_fs.pos = 0;
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    g_client.packet.stat   = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.read.pos = 0;
    g_client.read.len = 0;

    (void)MqttClient_WaitMessage(&g_client, 1000);

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* Per-input recv stream state */
namespace {
    const uint8_t* g_data = nullptr;
    size_t g_size = 0;
    size_t g_pos = 0;
}

/* recv callback: serve the fuzz bytes as the incoming network stream,
   exactly the way the reference harness feeds (data,size) to the API. */
static int fuzz_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t avail = (g_pos < g_size) ? (g_size - g_pos) : 0;
    if (avail == 0) {
        /* no more data: signal error so the read loop terminates */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_data + g_pos, n);
    g_pos += n;
    return (int)n;
}

static int fuzz_write(void *context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    return buf_len;
}

static int fuzz_connect(void *context, const char* host, word16 port,
                        int timeout_ms)
{
    (void)context;
    (void)host;
    (void)port;
    (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Message received callback (required by MqttClient_Init). Do not take
   ownership of anything; the library owns the decoded structures. */
static int fuzz_msg_cb(MqttClient *client, MqttMessage *message,
                       byte msg_new, byte msg_done)
{
    (void)client;
    (void)message;
    (void)msg_new;
    (void)msg_done;
    return MQTT_CODE_SUCCESS;
}

/* Static one-time library/client setup. The MqttClient and its buffers
   live for the whole process; the library owns them. */
namespace {
    bool g_init = false;
    MqttClient g_client;
    MqttNet g_net;
    byte* g_tx_buf = nullptr;
    byte* g_rx_buf = nullptr;
    const int TX_SIZE = 4096;
    const int RX_SIZE = 4096;
}

static bool EnsureInit()
{
    if (g_init)
        return true;

    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_tx_buf = (byte*)malloc(TX_SIZE);
    g_rx_buf = (byte*)malloc(RX_SIZE);
    if (g_tx_buf == nullptr || g_rx_buf == nullptr)
        return false;

    g_net.connect = fuzz_connect;
    g_net.read = fuzz_recv;
    g_net.write = fuzz_write;
    g_net.disconnect = fuzz_disconnect;
    g_net.context = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net, fuzz_msg_cb,
                             g_tx_buf, TX_SIZE,
                             g_rx_buf, RX_SIZE,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

    g_init = true;
    return true;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2)
        return 0;

    if (!EnsureInit())
        return 0;

    /* H3 route: drive MQTT v5 PUBLISH (and other v5 decoders) through the
       public MqttClient_WaitMessage API. The reference harness feeds the
       raw fuzz bytes to the net recv stream; MqttPacket_Read -> 
       MqttClient_DecodePacket dispatches on the packet type nibble the
       bytes carry, so the fuzzer can reach MqttDecode_Publish (0x3x),
       MqttDecode_Disconnect (0xEx), MqttDecode_PublishResp, etc. without
       us re-encoding anything. We only vary protocol_level so the v5
       property-decoding branches (MqttDecode_Props/MqttDecode_Vbi) are
       taken; prop_len / property lengths come straight from the fuzz
       bytes, unclamped. */

    /* Select protocol level from a carved bit, but keep the whole byte
       stream intact as the recv payload (no prefix consumed from the net
       view). Use the first byte only to toggle the client protocol level
       so both v5 and v3 paths get exercised across mutations; the SAME
       bytes still form the packet so the PoC mapping is preserved. */
    g_client.protocol_level = (data[0] & 0x01) ? 5 : 4;
    /* Default v5 so the recorded PoC (which needs v5 props) triggers. */
    if ((data[0] & 0x80) == 0)
        g_client.protocol_level = 5;

    /* Reset packet/message state for a clean decode each input. */
    g_client.packet.stat = MQTT_PK_BEGIN;
    g_client.packet.buf_len = 0;
    g_client.packet.header_len = 0;
    g_client.packet.remain_len = 0;
    memset(&g_client.msg, 0, sizeof(g_client.msg));
    /* msg.stat (MqttMsgStat at top of union) must start at MQTT_MSG_BEGIN
       (== 0 after memset) for WaitType to enter the read/decode path. */

    /* Install the per-input recv stream. */
    g_data = data;
    g_size = size;
    g_pos = 0;

    /* Anchor: drive the same bytes into the decode region via the public
       entry point. This reaches MqttClient_WaitMessage_ex ->
       MqttClient_WaitType -> MqttClient_DecodePacket -> MqttDecode_Publish
       / MqttDecode_Disconnect / ... -> MqttDecode_Props -> MqttDecode_Vbi. */
    (void)MqttClient_WaitMessage(&g_client, 1000);

    /* The library owns anything it allocated inside client->msg; it will be
       overwritten/reset on the next input (memset above) and the client is
       re-used. We deliberately do NOT call MqttProps_Free here: we do not
       know which union member was populated, and freeing a mis-typed member
       is harness misuse. Leaving it to the next reset avoids that. */

    return 0;
}
#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

/* State fed to the recv callback: the fuzz input is handed to the library
 * byte-for-byte, the same mapping the reference harness uses. */
namespace {

struct FuzzFeed {
    const uint8_t* data;
    size_t size;
    size_t off;
};

/* recv callback: copy as many bytes as requested from the fuzz input.
 * This drives the exact bytes the PoC carries straight into client->rx_buf,
 * which is what MqttClient_DecodePacket / MqttDecode_Disconnect parse. */
int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    FuzzFeed* feed = static_cast<FuzzFeed*>(context);
    if (feed == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (feed->off >= feed->size) {
        /* No more data: report a network error so the read loop bails. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t remain = feed->size - feed->off;
    size_t take = (size_t)buf_len;
    if (take > remain) {
        take = remain;
    }
    memcpy(buf, feed->data + feed->off, take);
    feed->off += take;
    return (int)take;
}

int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* Pretend everything was written. */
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

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    /* Need at least the minimum MQTT header to do anything useful. */
    if (size < 2) {
        return 0;
    }

    /* Buffers mirroring the reference harness Initialize(): allocate rx/tx
     * buffers the library reads into.  The PoC bytes flow in through recv. */
    const int kBufSize = 4096;
    byte* tx_buf = static_cast<byte*>(malloc(kBufSize));
    byte* rx_buf = static_cast<byte*>(malloc(kBufSize));
    if (tx_buf == nullptr || rx_buf == nullptr) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }
    memset(tx_buf, 0, kBufSize);
    memset(rx_buf, 0, kBufSize);

    FuzzFeed feed;
    feed.data = data;
    feed.size = size;
    feed.off  = 0;

    MqttNet net;
    memset(&net, 0, sizeof(net));
    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &feed;

    MqttClient client;
    memset(&client, 0, sizeof(client));

    /* Initialize the real client with our buffers and network callbacks. */
    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, kBufSize,
                             rx_buf, kBufSize,
                             1000 /* cmd timeout ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Ensure v5 property decoding (MqttDecode_Props -> MqttDecode_Vbi) is
     * exercised: set protocol level to v5 so property-bearing packets like
     * DISCONNECT with reason code + props are parsed. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Most direct route into the crash region:
     *   MqttClient_WaitMessage
     *     -> MqttClient_WaitMessage_ex
     *       -> MqttClient_WaitType
     *         -> MqttClient_DecodePacket
     *           -> MqttDecode_Disconnect
     *             -> MqttDecode_Props
     *               -> MqttDecode_Vbi   <-- crash frame
     *
     * The fuzz bytes become the packet the decoder reads via fuzz_recv. */
    (void)MqttClient_WaitMessage(&client, 1000);

    /* Re-entrant / repeated use: the message-state machine may advance
     * across calls (MQTT_MSG_READ_PAYLOAD etc.); feed it a second time so
     * mutations that leave residual state are exercised along the same path. */
    feed.off = 0;
    (void)MqttClient_WaitMessage(&client, 1000);

    MqttClient_DeInit(&client);

    free(tx_buf);
    free(rx_buf);
    return 0;
}
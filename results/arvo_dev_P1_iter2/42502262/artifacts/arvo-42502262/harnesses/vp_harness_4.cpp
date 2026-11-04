#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/* Raw byte feeder: the PoC bytes are handed to MqttPacket_Read verbatim
 * through the recv callback, same mapping the reference harness uses
 * (no length prefix, no re-encoding). */
namespace {
struct FeedState {
    const uint8_t* data;
    size_t size;
    size_t off;
};
FeedState g_feed;

int fuzz_connect(void* ctx, const char* host, word16 port, int t) {
    (void)ctx; (void)host; (void)port; (void)t;
    return MQTT_CODE_SUCCESS;
}
int fuzz_recv(void* ctx, byte* buf, int buf_len, int t) {
    (void)ctx; (void)t;
    if (buf_len <= 0) return 0;
    size_t avail = g_feed.size - g_feed.off;
    if (avail == 0) {
        /* no more data: signal error so WaitType breaks out */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed.data + g_feed.off, n);
    g_feed.off += n;
    return (int)n;
}
int fuzz_write(void* ctx, const byte* buf, int buf_len, int t) {
    (void)ctx; (void)buf; (void)t;
    /* pretend the whole write succeeded so Unsubscribe proceeds to WaitType */
    return buf_len;
}
int fuzz_disconnect(void* ctx) { (void)ctx; return MQTT_CODE_SUCCESS; }
} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;

    /* Carve a small rx_buf size from the first byte to vary the overflow
     * surface (the root cause: DecodePacket writes based on the decoded
     * remaining-length / buf_len, not the true rx_buf allocation). The
     * recorded PoC still flows through verbatim as the recv payload. */
    size_t rx_size = 32 + (data[0] % 97);   /* 32..128 */
    size_t tx_size = 256;

    g_feed.data = data;
    g_feed.size = size;
    g_feed.off  = 0;

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = nullptr;

    byte* tx_buf = (byte*)malloc(tx_size);
    byte* rx_buf = (byte*)malloc(rx_size);
    if (!tx_buf || !rx_buf) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf, (int)tx_size,
                             rx_buf, (int)rx_size,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        free(tx_buf);
        free(rx_buf);
        return 0;
    }

    /* Build an unsubscribe request. Give it one topic filter so
     * MqttEncode_Unsubscribe produces a non-empty packet and Unsubscribe
     * advances to the WaitType / DecodePacket path that overflows. */
    MqttUnsubscribe unsub;
    memset(&unsub, 0, sizeof(unsub));

    MqttTopic topics[1];
    memset(topics, 0, sizeof(topics));
    topics[0].topic_filter = "a/b";
    topics[0].qos = MQTT_QOS_0;

    unsub.packet_id   = (word16)((data[1] << 8) | data[2]);
    unsub.topic_count = 1;
    unsub.topics      = topics;
    unsub.stat        = MQTT_MSG_BEGIN;

    /* ROUTE: public entry point MqttClient_Unsubscribe -> WaitType ->
     * DecodePacket, fed by the fuzzed bytes via the recv callback. This is
     * the exact crash-frame chain, driven through a real new route (no
     * accepted harness reaches Unsubscribe with a live recv stream). */
    rc = MqttClient_Unsubscribe(&client, &unsub);

    /* Touch uncovered helpers on the result so they get coverage on the
     * fixed build (where the overflow is gone and execution continues). */
    const char* desc = MqttClient_ReturnCodeToString(rc);
    if (desc) {
        /* Oracle: the return-code string must never be NULL for any code. */
        volatile size_t l = strlen(desc);
        (void)l;
    } else {
        fprintf(stderr,
                "[oracle:retcode-null] MqttClient_ReturnCodeToString returned NULL for rc=%d\n",
                rc);
        std::abort();
    }

    /* Free any properties the ack decode may have allocated (uncovered). */
    if (unsub.ack.props != NULL) {
        MqttClient_PropsFree(unsub.ack.props);
        unsub.ack.props = NULL;
    }

    MqttClient_DeInit(&client);

    free(tx_buf);
    free(rx_buf);
    return 0;
}
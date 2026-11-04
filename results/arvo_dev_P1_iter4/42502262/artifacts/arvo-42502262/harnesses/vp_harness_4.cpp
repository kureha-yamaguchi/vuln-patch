#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <vector>
#include <string>

/* ---- Mock transport state ---- */
namespace {

struct RecvState {
    const uint8_t* buf;
    size_t len;
    size_t off;
};

static RecvState g_recv = { nullptr, 0, 0 };

static int mqtt_connect(void* context, const char* host, word16 port,
                        int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0) return 0;
    if (g_recv.off >= g_recv.len) {
        /* nothing more to feed */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t avail = g_recv.len - g_recv.off;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, g_recv.buf + g_recv.off, n);
    g_recv.off += n;
    return (int)n;
}

static int mqtt_write(void* context, const byte* buf, int buf_len,
                      int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend all bytes written successfully. */
    return buf_len;
}

static int mqtt_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* Run one decode path given a packet-type nibble and the raw PoC rx bytes.
 * This drives: allocate rx_buf, feed bytes via mock transport, then call a
 * public WaitType-driven entry point so MqttClient_DecodePacket runs against
 * an rx buffer sized by the allocation while remaining-length is attacker
 * controlled. */
static void DriveOnce(const uint8_t* rxbytes, size_t rxlen, size_t rx_alloc,
                      int mode) {
    if (rx_alloc < MQTT_PACKET_HEADER_MIN_SIZE) {
        rx_alloc = MQTT_PACKET_HEADER_MIN_SIZE;
    }

    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect = mqtt_connect;
    net.read = mqtt_recv;
    net.write = mqtt_write;
    net.disconnect = mqtt_disconnect;
    net.context = &client;

    /* Deliberately size rx_buf from the fuzzer (can be smaller than the
     * remaining-length declared in rxbytes) -- this is the controlling field
     * for the root cause. */
    std::vector<uint8_t> tx(1024);
    std::vector<uint8_t> rx(rx_alloc);

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx.data(), (int)tx.size(),
                             rx.data(), (int)rx.size(),
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return;
    }

#ifdef WOLFMQTT_V5
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* Feed fuzzer bytes into the mock transport. */
    g_recv.buf = rxbytes;
    g_recv.len = rxlen;
    g_recv.off = 0;

    if (mode == 0) {
        /* Anchor: Unsubscribe path (the PoC's own entry). */
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));
        unsub.packet_id = 1;
        unsub.stat = MQTT_MSG_WAIT; /* skip encode/write, go straight to wait */
        (void)MqttClient_Unsubscribe(&client, &unsub);
    }
    else if (mode == 1) {
        /* H2: PUBLISH decode via WaitMessage. */
        MqttObject msg;
        memset(&msg, 0, sizeof(msg));
        (void)MqttClient_WaitMessage_ex(&client, &msg, 1000);
    }
    else if (mode == 2) {
        /* Subscribe-ack sibling (H1) via Subscribe wait. */
        MqttSubscribe sub;
        memset(&sub, 0, sizeof(sub));
        sub.packet_id = 1;
        sub.stat = MQTT_MSG_WAIT;
        (void)MqttClient_Subscribe(&client, &sub);
    }
    else {
        /* Ping wait: another WaitType funnel. */
        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        ping.stat = MQTT_MSG_WAIT;
        (void)MqttClient_Ping_ex(&client, &ping);
    }

    g_recv.buf = nullptr;
    g_recv.len = 0;
    g_recv.off = 0;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    /* Carve the controlling fields explicitly, giving libFuzzer the full
     * range -- do NOT clamp rx_alloc to a safe value. */
    uint8_t sel = data[0] & 0x03;          /* which entry point to exercise */
    /* rx buffer allocation size: deliberately allow small values so a large
     * declared remaining-length overruns it. */
    uint16_t rx_alloc = (uint16_t)((data[1] << 8) | data[2]);
    /* keep it bounded but intentionally allow it to be smaller than the
     * declared packet length in the PoC body. */
    size_t alloc = (size_t)(rx_alloc % 4096);

    /* The remainder is the transport byte stream fed to MqttPacket_Read, which
     * builds the fixed header and remaining-length varint, exactly like the
     * reference harness's recv() path. First PoC byte is the packet type. */
    const uint8_t* rx = data + 3;
    size_t rxlen = size - 3;

    /* Anchor run: drive the exact PoC-style entry (unsubscribe) with the raw
     * transport bytes and a fuzzer-controlled rx allocation. */
    DriveOnce(rx, rxlen, alloc, 0);

    /* Exploration: same transport bytes, different public entry / packet
     * dialect selected by the fuzzer. All funnel through WaitType ->
     * DecodePacket, the common root-cause site. */
    DriveOnce(rx, rxlen, alloc, 1); /* H2: PUBLISH via WaitMessage */

    switch (sel) {
        case 0:
            DriveOnce(rx, rxlen, alloc, 2); /* H1: SubscribeAck */
            break;
        case 1:
            DriveOnce(rx, rxlen, alloc, 3); /* Ping funnel */
            break;
        default:
            break;
    }

    return 0;
}
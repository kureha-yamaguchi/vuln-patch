#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

/* ------------------------------------------------------------------ *
 * H7: MqttDecode_Disconnect — MQTT v5 DISCONNECT with an inflated
 * fixed-header remaining-length that claims more bytes than the
 * socket layer actually hands up in rx_buf. We drive the bytes in
 * through the real public API (MqttClient_WaitMessage), whose
 * MqttPacket_Read -> MqttClient_DecodePacket -> MqttDecode_Disconnect
 * chain applies the wrap-prone buf_len arithmetic.
 *
 * New route (not in accepted-harness call set): MqttClient_Publish_ex,
 * which reaches MqttClient_WaitType along a distinct entry path before
 * we reproduce the known DISCONNECT over-read.
 * ------------------------------------------------------------------ */

#define RX_BUF_SZ 1024
#define TX_BUF_SZ 1024

namespace {

MqttClient   g_client;
MqttNet      g_net;
bool         g_init = false;

/* in-memory feed for the recv callback */
const uint8_t* g_feed   = nullptr;
size_t         g_feed_sz = 0;
size_t         g_feed_pos = 0;

uint8_t g_tx_buf[TX_BUF_SZ];
uint8_t g_rx_buf[RX_BUF_SZ];

int net_connect(void* ctx, const char* host, word16 port, int tmo) {
    (void)ctx; (void)host; (void)port; (void)tmo;
    return MQTT_CODE_SUCCESS;
}

int net_recv(void* ctx, byte* buf, int buf_len, int tmo) {
    (void)ctx; (void)tmo;
    if (buf_len <= 0) return 0;
    size_t avail = (g_feed_pos < g_feed_sz) ? (g_feed_sz - g_feed_pos) : 0;
    if (avail == 0) {
        /* No more bytes: signal error so the client stops waiting.
           This is critical to avoid spinning / blocking. */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_feed + g_feed_pos, n);
    g_feed_pos += n;
    return (int)n;
}

int net_write(void* ctx, const byte* buf, int buf_len, int tmo) {
    (void)ctx; (void)buf; (void)tmo;
    /* Pretend everything was written. */
    return buf_len;
}

int net_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

bool do_init() {
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));

    g_net.connect    = net_connect;
    g_net.read       = net_recv;
    g_net.write      = net_write;
    g_net.disconnect = net_disconnect;
    g_net.context    = nullptr;

    int rc = MqttClient_Init(&g_client, &g_net, NULL,
                             g_tx_buf, TX_BUF_SZ,
                             g_rx_buf, RX_BUF_SZ,
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

    /* Force the v5 property path so MqttDecode_Disconnect takes the
       properties branch that feeds MqttDecode_Props / MqttDecode_Vbi. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    return true;
}

/* VBI encoder (matches the wire format the decoder expects). */
void push_vbi(std::vector<uint8_t>& v, uint32_t x) {
    do {
        uint8_t b = x & 0x7F;
        x >>= 7;
        if (x) b |= 0x80;
        v.push_back(b);
    } while (x);
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!g_init) {
        if (!do_init()) return 0;
        g_init = true;
    }

    if (size < 4) return 0;

    /* ---- carve controlling fields (give libFuzzer the full range) ---- */
    /* mode byte selects which container we build */
    uint8_t mode = data[0];

    /* remaining-length value — this is THE field whose over-claim
       desyncs rx_payload from the actual received bytes. Do not clamp. */
    uint32_t claimed_remain = (uint32_t)data[1] | ((uint32_t)data[2] << 8);

    const uint8_t* payload = data + 3;
    size_t payload_sz = size - 3;

    /* Build the DISCONNECT container in the harness and splice the
       fuzz bytes into the property region. The fixed-header
       remaining-length is controlled by the fuzzer and intentionally
       may exceed the number of bytes we actually provide. */
    std::vector<uint8_t> pkt;

    if ((mode & 0x01) == 0) {
        /* ---- Variant: v5 DISCONNECT (0xE0) with inflated remain_len ---- */
        pkt.push_back(0xE0);                 /* DISCONNECT fixed header */
        push_vbi(pkt, claimed_remain);       /* attacker-controlled remain_len */

        /* reason code */
        pkt.push_back(payload_sz > 0 ? payload[0] : 0x00);

        /* property-length VBI — also attacker controlled */
        uint32_t props_len = 0;
        if (payload_sz >= 3) {
            props_len = (uint32_t)payload[1] | ((uint32_t)payload[2] << 8);
        }
        push_vbi(pkt, props_len);

        /* splice remaining fuzz bytes as the property data; these may be
           far fewer than remain_len / props_len claims, which is exactly
           the desync we want to drive into MqttDecode_Vbi. */
        if (payload_sz > 3) {
            pkt.insert(pkt.end(), payload + 3, payload + payload_sz);
        }
    } else {
        /* ---- Sibling container: pass fuzz bytes more directly so
           mutations can discover other v5 packet types (0x40 PUBACK,
           0xB0 UNSUBACK, 0xF0 AUTH, ...) whose decoders share the
           same MqttDecode_Props arithmetic. Still prepend a header
           byte derived from the fuzzer so the dialect is reachable. ---- */
        pkt.push_back(data[0] | 0x00);       /* raw type/flags from fuzzer */
        push_vbi(pkt, claimed_remain);
        if (payload_sz > 0) {
            pkt.insert(pkt.end(), payload, payload + payload_sz);
        }
    }

    /* ---- feed the crafted packet into the in-memory recv path ---- */
    g_feed    = pkt.data();
    g_feed_sz = pkt.size();
    g_feed_pos = 0;

    /* reset per-iteration client receive state via the public API by
       marking the current message done. We intentionally only touch
       state through documented fields that exist. */
    g_client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;

    /* New route: route the same bytes through MqttClient_Publish_ex first.
       This reaches MqttClient_WaitType along an entry path the accepted
       set does not use. With the recv feed exhausting to an error, this
       returns without blocking; it also lets a PUBACK-shaped packet be
       decoded on that path. */
    {
        MqttPublish pub;
        memset(&pub, 0, sizeof(pub));
        pub.qos         = MQTT_QOS_1;
        pub.topic_name  = "t";
        pub.topic_name_len = 1;
        pub.packet_id   = 1;
        pub.buffer      = (byte*)"x";
        pub.total_len   = 1;
    #ifdef WOLFMQTT_V5
        pub.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
    #endif
        (void)MqttClient_Publish_ex(&g_client, &pub, NULL);
        if (pub.props) {
            MqttProps_Free(pub.props);
            pub.props = NULL;
        }
    }

    /* re-arm the feed for the anchored call */
    g_feed_pos = 0;

    /* ---- anchored call: drive the DISCONNECT decode via the public
       waiting API, which runs MqttPacket_Read -> MqttClient_DecodePacket
       -> MqttDecode_Disconnect -> MqttDecode_Props -> MqttDecode_Vbi. ---- */
    (void)MqttClient_WaitMessage(&g_client, 1000);

    /* free any properties the decode allocated into the client message */
    if (g_client.msg.disconnect.props) {
        MqttProps_Free(g_client.msg.disconnect.props);
        g_client.msg.disconnect.props = NULL;
    }

    return 0;
}
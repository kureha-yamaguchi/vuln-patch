#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ------------------------------------------------------------------ *
 * H2: MqttDecode_PublishResp (PUBACK/PUBREC/PUBREL/PUBCOMP with props)
 *
 * Route:
 *   MqttClient_WaitMessage -> WaitType -> DecodePacket
 *     -> MqttDecode_PublishResp -> MqttDecode_Props -> MqttDecode_Vbi
 *
 * The harness builds an MQTT v5 PublishResp container and feeds its
 * bytes into the library through the client's recv callback, driving
 * the real public API MqttClient_WaitMessage.
 * ------------------------------------------------------------------ */

namespace {

struct FuzzState {
    const uint8_t* data;
    size_t         size;
    size_t         pos;
};

static FuzzState g_fuzz;

/* Network callbacks -------------------------------------------------- */

static int net_connect(void* context, const char* host, word16 port,
                       int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int net_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms;
    if (buf_len <= 0)
        return 0;
    size_t remain = (g_fuzz.pos < g_fuzz.size) ? (g_fuzz.size - g_fuzz.pos) : 0;
    if (remain == 0) {
        /* no more bytes: signal timeout/EOF so library stops reading */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t n = (size_t)buf_len;
    if (n > remain) n = remain;
    memcpy(buf, g_fuzz.data + g_fuzz.pos, n);
    g_fuzz.pos += n;
    return (int)n;
}

static int net_write(void* context, const byte* buf, int buf_len,
                     int timeout_ms) {
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}

static int net_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/* One-time initialised library objects ------------------------------- */

struct Harness {
    MqttClient  client;
    MqttNet     net;
    byte        tx_buf[2048];
    byte        rx_buf[2048];
    bool        inited = false;
};

static Harness g_h;

static bool ensure_init() {
    if (g_h.inited)
        return true;

    memset(&g_h.client, 0, sizeof(g_h.client));
    memset(&g_h.net, 0, sizeof(g_h.net));

    g_h.net.connect    = net_connect;
    g_h.net.read       = net_recv;
    g_h.net.write      = net_write;
    g_h.net.disconnect = net_disconnect;
    g_h.net.context    = &g_h;

    int rc = MqttClient_Init(&g_h.client, &g_h.net, NULL,
                             g_h.tx_buf, (int)sizeof(g_h.tx_buf),
                             g_h.rx_buf, (int)sizeof(g_h.rx_buf),
                             1000);
    if (rc != MQTT_CODE_SUCCESS)
        return false;

#ifdef WOLFMQTT_V5
    g_h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    g_h.inited = true;
    return true;
}

/* VBI encoder (max 4 bytes) ------------------------------------------ */
static size_t encode_vbi(std::vector<uint8_t>& out, uint32_t val) {
    size_t n = 0;
    do {
        uint8_t b = val & 0x7F;
        val >>= 7;
        if (val) b |= 0x80;
        out.push_back(b);
        n++;
    } while (val && n < 4);
    return n;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 3)
        return 0;
    if (!ensure_init())
        return 0;

    /* Carve control fields from the fuzz input. */
    size_t off = 0;

    /* Select which PublishResp packet type. */
    const byte resp_types[4] = {
        MQTT_PACKET_TYPE_PUBLISH_ACK,
        MQTT_PACKET_TYPE_PUBLISH_REC,
        MQTT_PACKET_TYPE_PUBLISH_REL,
        MQTT_PACKET_TYPE_PUBLISH_COMP,
    };
    byte ptype = resp_types[data[off++] & 0x03];

    /* packet id high/low (fuzzer-controlled) */
    byte pid_hi = data[off++];
    byte pid_lo = data[off++];

    /* reason code (optional, fuzzer-controlled) */
    byte reason = (off < size) ? data[off++] : 0x00;

    /* props_len VBI -- fully fuzzer controlled, NOT clamped.
       Take up to 4 raw bytes as the encoded VBI so the fuzzer can make
       props_len exceed the real remaining buffer. */
    std::vector<uint8_t> proplen_vbi;
    {
        size_t take = 0;
        while (off < size && take < 4) {
            uint8_t b = data[off++];
            proplen_vbi.push_back(b);
            take++;
            if (!(b & 0x80)) break;
        }
        if (proplen_vbi.empty())
            proplen_vbi.push_back(0x00);
    }

    /* The rest of the input is the property payload bytes. */
    const uint8_t* payload = data + off;
    size_t payload_len = (off <= size) ? (size - off) : 0;

    /* Assemble the MQTT v5 PublishResp variable header + props. */
    std::vector<uint8_t> varhdr;
    varhdr.push_back(pid_hi);
    varhdr.push_back(pid_lo);
    varhdr.push_back(reason);
    for (uint8_t b : proplen_vbi)
        varhdr.push_back(b);
    for (size_t i = 0; i < payload_len; i++)
        varhdr.push_back(payload[i]);

    /* Build the full packet: fixed-header byte + remaining-length VBI +
       variable header/payload. */
    std::vector<uint8_t> packet;
    packet.push_back((uint8_t)(ptype << 4));          /* type/flags */
    encode_vbi(packet, (uint32_t)varhdr.size());      /* remaining length */
    packet.insert(packet.end(), varhdr.begin(), varhdr.end());

    /* Install the packet as the recv stream. */
    g_fuzz.data = packet.data();
    g_fuzz.size = packet.size();
    g_fuzz.pos  = 0;

    /* Reset packet parsing state so WaitType starts at BEGIN. */
    g_h.client.packet.stat = MQTT_PK_BEGIN;
    g_h.client.msg.stat.read = (MqttMsgState)MQTT_MSG_BEGIN;

    /* Drive the real public API into the touched region. */
    (void)MqttClient_WaitMessage(&g_h.client, 1000);

    return 0;
}
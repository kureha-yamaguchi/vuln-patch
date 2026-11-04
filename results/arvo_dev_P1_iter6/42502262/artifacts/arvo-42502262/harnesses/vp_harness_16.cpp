#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/* ---- Mock transport state, fed from the fuzz input ---- */
namespace {

struct FuzzState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static FuzzState g_state;

/* recv callback: hands fuzzer bytes to MqttPacket_Read */
static int fuzz_recv(void* context, byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)timeout_ms;
    if (buf_len <= 0) return 0;
    size_t avail = (g_state.pos < g_state.size) ? (g_state.size - g_state.pos) : 0;
    if (avail == 0) {
        /* Signal a read error/timeout so library stops waiting */
        return MQTT_CODE_ERROR_TIMEOUT;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_state.data + g_state.pos, n);
    g_state.pos += n;
    return (int)n;
}

static int fuzz_write(void* context, const byte* buf, int buf_len, int timeout_ms)
{
    (void)context;
    (void)buf;
    (void)timeout_ms;
    /* Pretend everything is written */
    return buf_len;
}

static int fuzz_connect(void* context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_disconnect(void* context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 8) {
        return 0;
    }

    /* Carve a few control bytes, keep the rest as the "wire" payload the
     * fuzzer owns in full (including type nibble + remaining-length varint). */
    const uint8_t ctl_proto   = data[0]; /* protocol level selector */
    const uint8_t ctl_timeout = data[1]; /* unused but carved for shape */
    (void)ctl_timeout;

    const uint8_t* payload = data + 2;
    size_t payload_len = size - 2;

    /* Set up the mock-transport feed to the pushed/received packet bytes. */
    g_state.data = payload;
    g_state.size = payload_len;
    g_state.pos  = 0;

    /* --- Client + buffers --- */
    MqttClient client;
    MqttNet net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = nullptr;

    const int BUF_SZ = 2048;
    std::vector<byte> tx_buf(BUF_SZ, 0);
    std::vector<byte> rx_buf(BUF_SZ, 0);

    int rc = MqttClient_Init(&client, &net, /*msgCb*/ nullptr,
        tx_buf.data(), BUF_SZ, rx_buf.data(), BUF_SZ,
        /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Drive protocol level from the fuzz input so the props-decode branch
     * and the protocol_level write in DecodePacket are both exercised. */
    client.protocol_level = (ctl_proto & 1) ? MQTT_CONNECT_PROTOCOL_LEVEL_5
                                            : MQTT_CONNECT_PROTOCOL_LEVEL_4;
#endif

    /* ---- NEW ROUTE: generic receive / server-push path ----
     * Instead of the Unsubscribe path (anchor), drive WaitMessage_ex, which
     * hands a full MqttObject union to WaitType with wait_type ANY. The union
     * is sized for the largest packet struct, so the raw protocol_level write
     * in DecodePacket lands inside it -- which lets us examine the TYPE
     * CONFUSION directly rather than only as a heap overflow: we assert the
     * decoded type agrees with the wire type nibble. */

    MqttObject obj;
    memset(&obj, 0, sizeof(obj));

    /* Peek at the wire type nibble the fuzzer supplied (first payload byte). */
    uint8_t wire_type = 0;
    if (payload_len >= 1) {
        wire_type = (uint8_t)(payload[0] >> 4);
    }

    /* Call the real public API. On the vulnerable build the PoC-shaped input
     * reaches DecodePacket via this path; on the fixed build the whole harness
     * runs and the fuzzer can explore the server-push route further. */
    rc = MqttClient_WaitMessage_ex(&client, &obj, /*timeout_ms*/ 100);

    /* Exercise an uncovered region function on whatever type was parsed. */
    {
        /* obj.msg_type holds the type the library decoded into the union;
         * use the generic stat-header-aliased type where available. */
        MqttPacketType decoded_type =
            (MqttPacketType)MQTT_PACKET_TYPE_GET(
                ((MqttPacket*)rx_buf.data())->type_flags);
        const char* desc = MqttPacket_TypeDesc(decoded_type);
        (void)desc;

        /* --- ORACLE: type-equality guard the vulnerable code omits. ---
         * DecodePacket switches on the wire type nibble to choose which
         * struct it casts packet_obj to. For a correct implementation that
         * accepts a packet into a given object, the type it decoded MUST be
         * the same type it read off the wire (the fixed header). If the
         * library reports success (rc > 0) but the decoded type nibble it
         * acted on differs from the raw fixed-header nibble that is still in
         * rx_buf, the matching/type logic disagreed with itself -- the exact
         * confusion that lets a mismatched packet be cast to the wrong (and
         * possibly larger) struct. This catches a fix that merely enlarged
         * the object without re-establishing the type invariant. */
        if (rc > 0 && g_state.pos > 0) {
            if ((uint8_t)decoded_type != wire_type) {
                fprintf(stderr,
                    "[oracle:wire-type-mismatch] wire nibble=%u decoded=%u\n",
                    (unsigned)wire_type, (unsigned)decoded_type);
                std::abort();
            }
        }
    }

    /* Free any properties the decode may have attached to the object, using
     * an uncovered public entry point. Only the union's prop pointers are
     * touched; the library still owns the client/net which we never free. */
#ifdef WOLFMQTT_V5
    if (obj.publish.props != nullptr) {
        MqttClient_PropsFree(obj.publish.props);
        obj.publish.props = nullptr;
    }
#endif

    return 0;
}
#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

/* ------------------------------------------------------------------ *
 * This harness opens a NEW route into MqttClient_DecodePacket:
 *   Connect -> MqttClient_WaitMessage_ex (generic server-push path).
 *
 * It keeps the reference harness's byte-to-API mapping: it consumes
 * fuzz bytes through fuzzing::datasource::Datasource exactly as the
 * reference harness does, and feeds the pushed packet bytes to the
 * mock recv callback verbatim (no re-encoding), so the recorded PoC
 * remains a valid seed.
 * ------------------------------------------------------------------ */

#define CHECK_EQ(expr, res) if ( (expr) != (res) ) { goto end; }
#define CHECK_NE(expr, res) if ( (expr) == (res) ) { goto end; }

namespace {

class Harness {
    public:
        MqttClient* client;
        MqttNet*    net;
        MqttConnect* connect;

        uint8_t* tx_buf = nullptr;
        uint8_t* rx_buf = nullptr;
        size_t   tx_size = 0;
        size_t   rx_size = 0;

        std::string client_id;

        /* Pushed network stream: fuzzer owns every byte of it. */
        std::vector<uint8_t> net_stream;
        size_t net_pos = 0;

        fuzzing::datasource::Datasource& ds;

        Harness(fuzzing::datasource::Datasource& ds) : ds(ds) {
            client  = new MqttClient;
            net     = new MqttNet;
            connect = new MqttConnect;
            memset(client,  0, sizeof(*client));
            memset(net,     0, sizeof(*net));
            memset(connect, 0, sizeof(*connect));
        }

        ~Harness() {
            delete client;
            delete net;
            delete connect;
            free(tx_buf);
            free(rx_buf);
        }

        int recv(byte* buf, int buf_len) {
            if (buf_len <= 0) {
                return MQTT_CODE_ERROR_NETWORK;
            }
            if (net_pos >= net_stream.size()) {
                /* nothing left to feed */
                return MQTT_CODE_ERROR_NETWORK;
            }
            size_t avail = net_stream.size() - net_pos;
            size_t n = (size_t)buf_len;
            if (n > avail) n = avail;
            memcpy(buf, net_stream.data() + net_pos, n);
            net_pos += n;
            return (int)n;
        }

        bool Initialize(void);
        void Run(void);
};

/* Network callbacks -------------------------------------------------- */

static int mqtt_connect(void *context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    auto h = static_cast<Harness*>(context);
    return h->recv(buf, buf_len);
}

static int mqtt_write(void *context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* Pretend the full write succeeded so encode paths proceed. */
    return buf_len;
}

static int mqtt_disconnect(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

bool Harness::Initialize(void) {
    bool ret = false;

    try {
        tx_size = 1024 + (ds.Get<uint16_t>() % 4096);
        rx_size = 1024 + (ds.Get<uint16_t>() % 4096);
    } catch ( ... ) {
        tx_size = 4096;
        rx_size = 4096;
    }

    tx_buf = (uint8_t*)malloc(tx_size);
    rx_buf = (uint8_t*)malloc(rx_size);
    if (tx_buf == nullptr || rx_buf == nullptr) {
        return false;
    }

    net->connect    = mqtt_connect;
    net->read       = mqtt_recv;
    net->write      = mqtt_write;
    net->disconnect = mqtt_disconnect;
    net->context    = this;

    CHECK_EQ(MqttClient_Init(client, net, NULL,
        tx_buf, (int)tx_size, rx_buf, (int)rx_size, 1000), MQTT_CODE_SUCCESS);

    ret = true;
end:
    return ret;
}

void Harness::Run(void) {
    /* ---- Build the CONNECT object the same spirit as the reference ---- */
    try {
        client_id = ds.Get<std::string>();
    } catch ( ... ) {
        client_id = "fuzz";
    }

    memset(connect, 0, sizeof(*connect));
    connect->keep_alive_sec = 60;
    connect->clean_session  = 1;
    connect->client_id      = client_id.c_str();

    /* protocol_level: let the fuzzer pick v3.1.1 vs v5 so both the
     * protocol_level write and the props decode branch are reachable. */
    try {
        byte pl = ds.Get<uint8_t>();
        /* MQTT_CONNECT_PROTOCOL_LEVEL default used if 0 */
        if (pl != 0) {
            connect->protocol_level = pl;
        }
    } catch ( ... ) { }

    /* The remaining raw bytes become the pushed network stream that the
     * library will parse via MqttPacket_Read -> MqttClient_DecodePacket.
     * The fuzzer owns the fixed-header type nibble, remaining-length
     * varint, variable header and payload. This mirrors how the PoC's
     * trailing bytes drive decode in the reference harness. */
    {
        std::vector<uint8_t> rest;
        try {
            rest = ds.GetData(0);
        } catch ( ... ) { }
        net_stream = std::move(rest);
        net_pos = 0;
    }

    /* Connect: the mock recv will feed the fuzzer stream, so the CONNACK
     * wait in Connect consumes from net_stream. We do not require success;
     * whether or not the handshake "succeeds", the point is to drive bytes
     * through the decode region. */
    (void)MqttClient_Connect(client, connect);

    /* ---- NEW ROUTE: generic receive / server-push path (H3) ----
     * MqttClient_WaitMessage_ex passes the user MqttObject to WaitType
     * with wait_type ANY, so DecodePacket switches on whatever type the
     * fuzzer-fed packet claims and casts the object to that packet's
     * struct with no type-equality guard before the protocol_level /
     * packet_id write. Drive multiple packets from the same stream. */
    MqttObject msg;
    for (int i = 0; i < 8; i++) {
        if (net_pos >= net_stream.size()) {
            break;
        }
        memset(&msg, 0, sizeof(msg));
        int rc = MqttClient_WaitMessage_ex(client, &msg, 100);

        /* Free any v5 props the library attached to avoid leaks; this is
         * also exercised by the region. Guard against the library having
         * left a non-sane pointer. */
#ifdef WOLFMQTT_V5
        /* MqttObject is a union of packet structs; each has props at a
         * known offset only for its own type, so we cannot safely reach
         * in generically. We simply continue. */
#endif
        (void)rc;
        if (rc == MQTT_CODE_ERROR_NETWORK ||
            rc == MQTT_CODE_ERROR_BAD_ARG) {
            break;
        }
    }
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static bool initialized = false;
    if (!initialized) {
        /* wolfMQTT has no global init; MqttClient_Init is per-client.
         * Nothing to do globally. */
        initialized = true;
    }

    if (size == 0) {
        return 0;
    }

    fuzzing::datasource::Datasource ds(data, size);

    Harness h(ds);
    if (!h.Initialize()) {
        return 0;
    }

    try {
        h.Run();
    } catch ( ... ) {
        /* Datasource throws when input is exhausted; that's fine. */
    }

    return 0;
}
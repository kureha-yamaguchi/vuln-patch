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

/* Mirror the reference harness's buffer sizes */
#define TX_BUF_SIZE 1024
#define RX_BUF_SIZE 1024

namespace {

/* This class mirrors the way the reference harness drives the MqttClient:
 * - the Datasource is the single source of fuzz bytes
 * - the recv() callback pulls response-packet bytes from the SAME datasource
 *   (so the PoC's bytes become the "server" response fed into MqttPacket_Read
 *    and hence into MqttClient_DecodePacket)
 * We diverge from the reference by routing into MqttClient_Connect (H3) so
 * that MqttDecode_ConnectAck runs on an attacker-controlled packet header,
 * reaching the per-type decode-into-fixed-object pattern that is the root
 * cause of the original crash.
 */
class ConnectFuzzer {
    MqttClient client;
    MqttNet net;
    fuzzing::datasource::Datasource& ds;
    std::vector<uint8_t> tx_buf;
    std::vector<uint8_t> rx_buf;
    bool inited = false;

public:
    ConnectFuzzer(fuzzing::datasource::Datasource& ds_)
        : ds(ds_), tx_buf(TX_BUF_SIZE), rx_buf(RX_BUF_SIZE) {
        memset(&client, 0, sizeof(client));
        memset(&net, 0, sizeof(net));
    }

    ~ConnectFuzzer() {
        if (inited) {
            /* best-effort teardown */
            (void)MqttClient_DeInit(&client);
        }
    }

    /* recv callback: feed response bytes straight from the datasource.
     * This is the key mapping that makes the recorded PoC a valid seed:
     * MqttPacket_Read reads the fixed header then the remaining length from
     * these bytes, exactly as the reference harness's recv() does. */
    int recv(byte* buf, int buf_len) {
        if (buf_len <= 0) return 0;
        int got = 0;
        try {
            for (; got < buf_len; got++) {
                buf[got] = ds.Get<uint8_t>();
            }
        } catch (...) {
            /* datasource exhausted */
            if (got == 0) {
                return MQTT_CODE_ERROR_NETWORK;
            }
        }
        return got;
    }

    int write(const byte* /*buf*/, int buf_len) {
        /* pretend the full packet was written */
        return buf_len;
    }

    bool Initialize() {
        net.connect = &ConnectFuzzer::net_connect;
        net.read    = &ConnectFuzzer::net_recv;
        net.write   = &ConnectFuzzer::net_write;
        net.disconnect = &ConnectFuzzer::net_disconnect;
        net.context = this;

        int rc = MqttClient_Init(&client, &net, nullptr,
            tx_buf.data(), (int)tx_buf.size(),
            rx_buf.data(), (int)rx_buf.size(),
            1000 /* cmd_timeout_ms */);
        if (rc != MQTT_CODE_SUCCESS) {
            return false;
        }
        inited = true;
        return true;
    }

    /* H3: drive MqttClient_Connect, whose CONNECT_ACK wait passes a
     * fixed-size MqttConnectAck object into MqttClient_DecodePacket.
     * The decoded packet_type comes from the wire (the PoC bytes via recv),
     * so an attacker-chosen type byte / property length reaches the
     * per-type decoder against a small caller object. */
    void Run() {
        if (!inited) return;

        /* Carve a protocol level from the datasource so the fuzzer can
         * steer V5 vs V4 property-parsing paths explicitly (not clamped). */
        byte proto = 5;
        try {
            proto = ds.Get<uint8_t>();
        } catch (...) {}
        /* Give libFuzzer the whole range; V5 path (level>=5) exercises the
         * property-length trust that is central to the root cause. */
#ifdef WOLFMQTT_V5
        client.protocol_level = proto ? proto : 4;
#endif

        std::string client_id;
        try {
            client_id = ds.Get<std::string>();
        } catch (...) {
            client_id = "fuzz";
        }

        MqttConnect connect;
        memset(&connect, 0, sizeof(connect));
        connect.keep_alive_sec = 60;
        connect.clean_session = 1;
        connect.client_id = client_id.c_str();
#ifdef WOLFMQTT_V5
        connect.protocol_level = client.protocol_level;
#endif

        /* The ConnectAck object inside MqttConnect (connect.ack) is the
         * fixed-size caller object the decoder writes into. */
        int rc = MqttClient_Connect(&client, &connect);
        (void)rc;

#ifdef WOLFMQTT_V5
        /* Clean up any properties the decode may have attached. */
        if (connect.ack.props != nullptr) {
            MqttClient_PropsFree(connect.ack.props);
            connect.ack.props = nullptr;
        }
#endif
    }

    /* static trampolines for MqttNet callbacks */
    static int net_connect(void* ctx, const char* /*host*/, word16 /*port*/,
                           int /*timeout_ms*/) {
        (void)ctx;
        return MQTT_CODE_SUCCESS;
    }
    static int net_recv(void* ctx, byte* buf, int buf_len, int /*timeout_ms*/) {
        return static_cast<ConnectFuzzer*>(ctx)->recv(buf, buf_len);
    }
    static int net_write(void* ctx, const byte* buf, int buf_len,
                         int /*timeout_ms*/) {
        return static_cast<ConnectFuzzer*>(ctx)->write(buf, buf_len);
    }
    static int net_disconnect(void* ctx) {
        (void)ctx;
        return MQTT_CODE_SUCCESS;
    }
};

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }

    fuzzing::datasource::Datasource ds(data, size);

    try {
        ConnectFuzzer fuzzer(ds);
        if (!fuzzer.Initialize()) {
            return 0;
        }
        fuzzer.Run();
    } catch (...) {
        /* datasource exhaustion or std exceptions — not a finding */
    }

    return 0;
}
#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

/*
 * H2 variant: drive Connect -> MqttClient_Auth (WOLFMQTT_V5 AUTH exchange).
 *
 * MqttClient_Auth is NOT in the "already called" list, so this opens a new
 * route into MqttClient_WaitType / MqttClient_HandlePacket / DecodePacket.
 * It hands &auth (a small MqttAuth) to WaitType with wait_type AUTH. The
 * fuzzer owns the broker reply fixed-header type nibble, so a received
 * CONNACK / PUBLISH / SUBACK (a larger struct) that gets matched is cast up
 * in DecodePacket, whose first write (protocol_level / packet_id) lands past
 * the end of the auth object. Same unchecked wire-type assumption as the PoC,
 * reached through a different public entry point.
 *
 * The network recv callback replays the fuzz bytes verbatim (same mapping as
 * the reference harness: bytes-in, no re-encoding), so the recorded PoC is a
 * valid seed.
 */

/* ---- mock network state, fed from the fuzz input ---- */
namespace {

struct FuzzNet {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

FuzzNet g_net;

int net_connect(void* /*context*/, const char* /*host*/, word16 /*port*/,
                int /*timeout_ms*/) {
    return MQTT_CODE_SUCCESS;
}

int net_recv(void* context, byte* buf, int buf_len, int /*timeout_ms*/) {
    FuzzNet* n = static_cast<FuzzNet*>(context);
    if (n == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (n->pos >= n->size) {
        /* no more data: signal network error so the client bails */
        return MQTT_CODE_ERROR_NETWORK;
    }
    int avail = (int)(n->size - n->pos);
    int take = (buf_len < avail) ? buf_len : avail;
    memcpy(buf, n->data + n->pos, (size_t)take);
    n->pos += (size_t)take;
    return take;
}

int net_write(void* /*context*/, const byte* /*buf*/, int buf_len,
              int /*timeout_ms*/) {
    /* pretend everything was written */
    return buf_len;
}

int net_disconnect(void* /*context*/) {
    return MQTT_CODE_SUCCESS;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    /* Need at least a couple of bytes to make any reply meaningful. */
    if (size < 2) {
        return 0;
    }

    /* buffers for client tx/rx */
    static const int kBufLen = 1024;
    std::vector<byte> tx_buf(kBufLen, 0);
    std::vector<byte> rx_buf(kBufLen, 0);

    MqttClient client;
    memset(&client, 0, sizeof(client));

    MqttNet net;
    memset(&net, 0, sizeof(net));

    /* Carve the fuzz bytes into the mock reply stream.
     * We splice a fixed MQTT header prefix so the fuzzer starts "inside" the
     * right dialect: the controlling field (the fixed-header type nibble and
     * packet_id) comes straight from the fuzz bytes, unclamped. We keep the
     * reference harness mapping by replaying (data,size) verbatim into recv. */
    g_net.data = data;
    g_net.size = size;
    g_net.pos  = 0;

    net.connect    = net_connect;
    net.read       = net_recv;
    net.write      = net_write;
    net.disconnect = net_disconnect;
    net.context    = &g_net;

    int rc = MqttClient_Init(&client, &net, NULL,
                             tx_buf.data(), kBufLen,
                             rx_buf.data(), kBufLen,
                             1000 /* cmd_timeout_ms */);
    if (rc != MQTT_CODE_SUCCESS) {
        return 0;
    }

#ifdef WOLFMQTT_V5
    /* Select protocol level v5 so the AUTH path and props-decode branch are
     * enabled; also gates the protocol_level write in DecodePacket. */
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    /* -------- route-in step 1: Connect --------
     * Establishes handshake state and drives WaitType/DecodePacket for the
     * CONNACK reply first (the first slice of fuzz bytes). We don't care about
     * success; we just want the client in a post-connect state and the mock
     * stream advanced. */
    {
        MqttConnect connect;
        memset(&connect, 0, sizeof(connect));
        connect.keep_alive_sec = 60;
        connect.clean_session  = 1;
        connect.client_id      = "f";
#ifdef WOLFMQTT_V5
        connect.protocol_level = client.protocol_level;
#endif
        (void)MqttClient_Connect(&client, &connect);
    }

    /* -------- route-in step 2: AUTH --------
     * This is the sibling site. MqttClient_Auth gives &auth (small MqttAuth)
     * to WaitType with wait_type AUTH. Whatever fixed-header type the fuzzer
     * fed into the reply stream is taken as a match-candidate; a larger-struct
     * packet type cast onto this object overflows in DecodePacket's first
     * write. We allocate auth on the heap so ASAN sees a tight allocation. */
#ifdef WOLFMQTT_V5
    {
        MqttAuth* auth = (MqttAuth*)calloc(1, sizeof(MqttAuth));
        if (auth != NULL) {
            /* leave stat at MQTT_MSG_BEGIN (zeroed) so WaitType reads a packet */
            auth->reason_code = MQTT_REASON_CONT_AUTH;
            (void)MqttClient_Auth(&client, auth);
            free(auth);
        }
    }
#else
    /* If v5 is not compiled in, fall back to the ping keep-alive sibling,
     * which also hands a small object (MqttPing) to WaitType with a
     * fuzzer-chosen reply type. */
    {
        MqttPing* ping = (MqttPing*)calloc(1, sizeof(MqttPing));
        if (ping != NULL) {
            (void)MqttClient_Ping_ex(&client, ping);
            free(ping);
        }
    }
#endif

    return 0;
}
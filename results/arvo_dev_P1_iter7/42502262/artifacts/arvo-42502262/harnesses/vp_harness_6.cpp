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

/* ---- forward decl for the C callbacks ---- */
class WaitMsgFuzzer;

static int mqtt_connect_cb(void *context, const char* host, word16 port,
    int timeout_ms)
{
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv_cb(void *context, byte* buf, int buf_len, int timeout_ms);
static int mqtt_write_cb(void *context, const byte* buf, int buf_len,
    int timeout_ms)
{
    (void)context; (void)buf; (void)timeout_ms;
    /* pretend everything was written */
    return buf_len;
}
static int mqtt_disconnect_cb(void *context)
{
    (void)context;
    return MQTT_CODE_SUCCESS;
}

/*
 * H5 harness: drive the decode/type-confusion region through
 * MqttClient_WaitMessage_ex, a public WaitType entry point not reached by
 * any accepted harness. The recv callback is fed from the fuzzed datasource
 * exactly as the reference harness does (byte-for-byte, no re-encoding), so
 * the recorded PoC still drives the same network reads. After a connect we
 * call MqttClient_WaitMessage_ex with a heap-allocated MqttObject: a returned
 * oversized PUBLISH/ACK decoded into the object member overflows along a
 * distinct caller the fix may not have hardened.
 */
class WaitMsgFuzzer {
    public:
        fuzzing::datasource::Datasource& ds;

        MqttClient client;
        MqttNet    net;

        std::vector<uint8_t> tx_buf;
        std::vector<uint8_t> rx_buf;

        WaitMsgFuzzer(fuzzing::datasource::Datasource& ds_) : ds(ds_) {
            memset(&client, 0, sizeof(client));
            memset(&net, 0, sizeof(net));
            tx_buf.resize(4096);
            rx_buf.resize(4096);
        }

        /* Feed network reads straight from the fuzzed datasource, mirroring
         * the reference harness's recv() exactly: consume a block of bytes
         * and copy as many as requested. */
        int recv(byte* buf, const int buf_len) {
            if (buf_len <= 0) {
                return 0;
            }
            try {
                const auto data = ds.GetData(0, 1, (size_t)buf_len);
                if (data.empty()) {
                    return MQTT_CODE_ERROR_NETWORK;
                }
                const size_t toCopy = data.size() < (size_t)buf_len ?
                    data.size() : (size_t)buf_len;
                memcpy(buf, data.data(), toCopy);
                return (int)toCopy;
            } catch ( ... ) {
                return MQTT_CODE_ERROR_NETWORK;
            }
        }

        bool Initialize(void) {
            int rc;

            net.connect    = mqtt_connect_cb;
            net.read       = mqtt_recv_cb;
            net.write      = mqtt_write_cb;
            net.disconnect = mqtt_disconnect_cb;
            net.context    = this;

            rc = MqttClient_Init(&client, &net, NULL,
                tx_buf.data(), (int)tx_buf.size(),
                rx_buf.data(), (int)rx_buf.size(),
                1000 /* cmd_timeout_ms */);
            if (rc != MQTT_CODE_SUCCESS) {
                return false;
            }

        #ifdef WOLFMQTT_V5
            /* Let the fuzzer choose the protocol dialect so the v5 property /
             * protocol_level writes in DecodePacket are also in play. */
            try {
                client.protocol_level = (ds.Get<uint8_t>() & 1) ?
                    MQTT_CONNECT_PROTOCOL_LEVEL_5 :
                    MQTT_CONNECT_PROTOCOL_LEVEL_4;
            } catch ( ... ) {
                client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_4;
            }
        #endif

            return true;
        }

        void Run(void) {
            int rc;

            /* --- Attempt a connect so client state is established. The
             * recv callback supplies the CONNACK (or whatever the fuzzed
             * bytes decode to). We tolerate any result. --- */
            {
                MqttConnect connect;
                memset(&connect, 0, sizeof(connect));
                std::string clientId;
                try {
                    clientId = ds.Get<std::string>();
                } catch ( ... ) { }
                connect.client_id   = clientId.c_str();
                connect.keep_alive_sec = 60;
                connect.clean_session  = 1;
            #ifdef WOLFMQTT_V5
                connect.protocol_level = client.protocol_level;
            #endif
                rc = MqttClient_Connect(&client, &connect);
                (void)rc;
            }

            /* --- H5: call MqttClient_WaitMessage_ex with a heap-allocated
             * MqttObject. This is the distinct route into WaitType ->
             * HandlePacket -> DecodePacket. The returned packet (driven by
             * fuzz bytes through recv) may be an oversized PUBLISH or ACK
             * that DecodePacket writes past the waiting object. We allocate
             * the object on the heap so ASan can observe any overflow with a
             * tight redzone, just like the PoC's heap MqttUnsubscribe. --- */
            {
                MqttObject* msg = (MqttObject*)malloc(sizeof(MqttObject));
                if (msg != NULL) {
                    memset(msg, 0, sizeof(MqttObject));

                    /* Repeated / re-entrant use: run several wait cycles so
                     * stale READ state and extra packets returned by the
                     * fuzzed transport can be carried across calls. */
                    for (int i = 0; i < 4; i++) {
                        rc = MqttClient_WaitMessage_ex(&client, msg, 1000);
                        if (rc == MQTT_CODE_ERROR_NETWORK ||
                            rc == MQTT_CODE_ERROR_TIMEOUT) {
                            break;
                        }
                    #ifdef WOLFMQTT_V5
                        /* free any props the decode may have attached so we
                         * don't leak across iterations (library owns the
                         * object, but props are separately allocated). */
                        if (msg->publish.props != NULL) {
                            MqttClient_PropsFree(msg->publish.props);
                            msg->publish.props = NULL;
                        }
                    #endif
                        /* reset stat so the next wait starts a fresh read */
                        memset(msg, 0, sizeof(MqttObject));
                    }

                    free(msg);
                }
            }
        }
};

static int mqtt_recv_cb(void *context, byte* buf, int buf_len, int timeout_ms)
{
    (void)timeout_ms;
    auto f = static_cast<WaitMsgFuzzer*>(context);
    return f->recv(buf, buf_len);
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 4) {
        return 0;
    }

    fuzzing::datasource::Datasource ds(data, size);

    try {
        WaitMsgFuzzer fuzzer(ds);
        if (fuzzer.Initialize()) {
            fuzzer.Run();
        }
    } catch ( ... ) {
        /* datasource ran out of bytes; nothing more to do */
    }

    return 0;
}
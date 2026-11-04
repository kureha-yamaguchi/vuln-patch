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

#define MAX_TOPICS 50

namespace {

class Harness {
public:
    MqttClient client;
    MqttNet net;

    uint8_t* tx_buf = nullptr;
    uint8_t* rx_buf = nullptr;
    size_t tx_size = 0;
    size_t rx_size = 0;

    // recv stream fed to the library
    std::vector<uint8_t> recv_data;
    size_t recv_pos = 0;

    std::string client_id;

    bool initialized = false;

    int recv(byte* buf, int buf_len) {
        if (buf_len <= 0) return 0;
        if (recv_pos >= recv_data.size()) {
            return MQTT_CODE_ERROR_NETWORK;
        }
        size_t avail = recv_data.size() - recv_pos;
        size_t n = (size_t)buf_len;
        if (n > avail) n = avail;
        memcpy(buf, recv_data.data() + recv_pos, n);
        recv_pos += n;
        return (int)n;
    }
};

static int mqtt_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}

static int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    auto h = static_cast<Harness*>(context);
    return h->recv(buf, buf_len);
}

static int mqtt_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)context; (void)timeout_ms; (void)buf;
    return buf_len;
}

static int mqtt_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    fuzzing::datasource::Datasource ds(data, size);

    Harness h;
    memset(&h.client, 0, sizeof(h.client));
    memset(&h.net, 0, sizeof(h.net));

    // Net callbacks
    h.net.connect = mqtt_connect;
    h.net.read = mqtt_recv;
    h.net.write = mqtt_write;
    h.net.disconnect = mqtt_disconnect;
    h.net.context = &h;

    // Allocate tx/rx buffers (match reference: sizes derived from datasource)
    try {
        h.tx_size = 1024;
        h.rx_size = 1024;
    } catch (...) {
        return 0;
    }

    h.tx_buf = (uint8_t*)malloc(h.tx_size);
    h.rx_buf = (uint8_t*)malloc(h.rx_size);
    if (h.tx_buf == nullptr || h.rx_buf == nullptr) {
        free(h.tx_buf);
        free(h.rx_buf);
        return 0;
    }

    int rc = MqttClient_Init(&h.client, &h.net, nullptr,
                             h.tx_buf, (int)h.tx_size,
                             h.rx_buf, (int)h.rx_size,
                             1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(h.tx_buf);
        free(h.rx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    h.client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    // The rest of the datasource bytes become the recv stream,
    // matching the reference harness where the remaining bytes drive recv().
    // Consume a few bytes first to mirror how the reference derives metadata,
    // then feed the remainder straight to recv (no re-encoding).
    try {
        // Mirror reference: consume a packet id etc. from the datasource,
        // but keep the recv stream = raw remaining bytes.
        // We read the whole remaining buffer as the recv feed.
        std::vector<uint8_t> payload = ds.GetData(0);
        h.recv_data = std::move(payload);
    } catch (...) {
        h.recv_data.assign(data, data + size);
    }
    h.recv_pos = 0;

    // EXPLORATION ROUTE (H7): AUTH path — reaches MqttClient_Auth -> WaitType
    // -> DecodePacket (AUTH branch) with the fuzzed recv stream.
    // Done BEFORE the anchoring unsubscribe call so on the fixed build the
    // AUTH route is still explored.
#ifdef WOLFMQTT_V5
    {
        MqttAuth auth;
        memset(&auth, 0, sizeof(auth));
        // reason_code controlled by fuzzer (carve from recv stream start)
        if (!h.recv_data.empty()) {
            auth.reason_code = (byte)h.recv_data[0];
        }
        auth.props = nullptr;

        size_t saved_pos = h.recv_pos;
        try {
            (void)MqttClient_Auth(&h.client, &auth);
        } catch (...) {
            // library-thrown; swallow and continue
        }
        // Free any props the library allocated on the auth object.
        if (auth.props != nullptr) {
            MqttClient_PropsFree(auth.props);
            auth.props = nullptr;
        }
        // reset recv stream position so the anchor path sees the same bytes
        h.recv_pos = saved_pos;
    }
#endif

    // ANCHOR ROUTE: unsubscribe path — reproduces the PoC's route into
    // MqttClient_DecodePacket via UNSUBSCRIBE_ACK.
    {
        MqttUnsubscribe unsub;
        memset(&unsub, 0, sizeof(unsub));

        // Build a single topic from datasource (as reference does).
        std::string topic_filter;
        try {
            topic_filter = ds.Get<std::string>();
        } catch (...) {
            topic_filter = "t";
        }

        MqttTopic topic;
        memset(&topic, 0, sizeof(topic));
        topic.topic_filter = topic_filter.c_str();
        topic.qos = MQTT_QOS_0;

        unsub.packet_id = 1;
        unsub.topic_count = 1;
        unsub.topics = &topic;

        memset(&unsub.ack, 0, sizeof(unsub.ack));

        // Reset recv to the beginning so the anchoring call consumes the PoC
        // recv stream from the start (same mapping as reference harness).
        h.recv_pos = 0;

        try {
            (void)MqttClient_Unsubscribe(&h.client, &unsub);
        } catch (...) {
            // library-thrown exception
        }

#ifdef WOLFMQTT_V5
        if (unsub.ack.props != nullptr) {
            MqttClient_PropsFree(unsub.ack.props);
            unsub.ack.props = nullptr;
        }
#endif
    }

    free(h.tx_buf);
    free(h.rx_buf);
    return 0;
}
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

/* Mock network layer fed from the Datasource, mirroring the reference harness's
 * byte-to-API mapping: all received bytes come from ds.GetData(). */
namespace {

class PubFuzzer {
public:
    fuzzing::datasource::Datasource& ds;
    MqttClient* client = nullptr;
    MqttNet*    net = nullptr;

    uint8_t* tx_buf = nullptr;
    uint8_t* rx_buf = nullptr;
    size_t tx_size = 0;
    size_t rx_size = 0;

    std::vector<uint8_t> recv_stream;
    size_t recv_pos = 0;

    std::string client_id;
    std::string topic_str;

    PubFuzzer(fuzzing::datasource::Datasource& ds) : ds(ds) {}

    ~PubFuzzer() {
        if (client) { delete client; }
        if (net) { delete net; }
        if (tx_buf) { free(tx_buf); }
        if (rx_buf) { free(rx_buf); }
    }

    int recv(byte* buf, int buf_len) {
        if (buf == nullptr || buf_len <= 0) {
            return MQTT_CODE_ERROR_NETWORK;
        }
        int n = 0;
        while (n < buf_len && recv_pos < recv_stream.size()) {
            buf[n++] = recv_stream[recv_pos++];
        }
        if (n == 0) {
            /* No more mock data: signal network error to unwind cleanly. */
            return MQTT_CODE_ERROR_NETWORK;
        }
        return n;
    }

    int write(int buf_len) {
        /* Pretend the full packet was written. */
        return buf_len;
    }

    bool Initialize();
    void Run();
};

int mqtt_connect(void* context, const char* host, word16 port, int timeout_ms) {
    (void)context; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}
int mqtt_recv(void* context, byte* buf, int buf_len, int timeout_ms) {
    (void)timeout_ms;
    auto f = static_cast<PubFuzzer*>(context);
    return f->recv(buf, buf_len);
}
int mqtt_write(void* context, const byte* buf, int buf_len, int timeout_ms) {
    (void)buf; (void)timeout_ms;
    auto f = static_cast<PubFuzzer*>(context);
    return f->write(buf_len);
}
int mqtt_disconnect(void* context) {
    (void)context;
    return MQTT_CODE_SUCCESS;
}

bool PubFuzzer::Initialize() {
    bool ret = false;

    client = new MqttClient;
    net = new MqttNet;
    memset(client, 0, sizeof(*client));
    memset(net, 0, sizeof(*net));

    net->connect = mqtt_connect;
    net->read = mqtt_recv;
    net->write = mqtt_write;
    net->disconnect = mqtt_disconnect;
    net->context = this;

    try {
        tx_size = 1024 + (ds.Get<uint16_t>() % 4096);
        rx_size = 1024 + (ds.Get<uint16_t>() % 4096);
    } catch (...) {
        tx_size = 1024;
        rx_size = 1024;
    }

    tx_buf = (uint8_t*)malloc(tx_size);
    rx_buf = (uint8_t*)malloc(rx_size);
    if (!tx_buf || !rx_buf) {
        return false;
    }

    if (MqttClient_Init(client, net, nullptr,
            tx_buf, (int)tx_size, rx_buf, (int)rx_size,
            1000) != MQTT_CODE_SUCCESS) {
        return false;
    }

    /* The entire remaining datasource becomes the broker's reply stream.
     * This preserves the reference harness's bytes-to-API mapping: whatever
     * the fuzzer feeds is what MqttPacket_Read sees as received packets. */
    try {
        const auto data = ds.GetData(0);
        recv_stream.assign(data.begin(), data.end());
    } catch (...) {
    }

    ret = true;
    return ret;
}

void PubFuzzer::Run() {
    /* --- Connect handshake. The broker reply (CONNACK etc.) is driven from
     * the fuzz-controlled recv stream. --- */
    MqttConnect connect;
    memset(&connect, 0, sizeof(connect));

    client_id = "fuzzclient";
    connect.client_id = client_id.c_str();
    connect.keep_alive_sec = 60;
    connect.clean_session = 1;
#ifdef WOLFMQTT_V5
    connect.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL;
#endif

    /* Connect will call WaitType for CONNACK; a mismatched wire type here
     * already exercises the DecodePacket cast into &connect.ack. */
    (void)MqttClient_Connect(client, &connect);

    /* --- H4: Publish at QoS >= 1 so the ack-wait path runs.
     * Heap-allocate MqttPublish so the resp object sits in a bounded heap
     * allocation; a wrong-type ack matched by WaitType will be cast up by
     * DecodePacket and overflow the small resp struct. --- */
    MqttPublish* publish = new MqttPublish;
    memset(publish, 0, sizeof(*publish));

    /* QoS 1 or 2 so WaitType is invoked for a PUBACK/PUBREC. */
    MqttQoS qos = MQTT_QOS_1;
    try {
        switch (ds.Get<uint8_t>() % 2) {
            case 0: qos = MQTT_QOS_1; break;
            case 1: qos = MQTT_QOS_2; break;
        }
    } catch (...) {
        qos = MQTT_QOS_1;
    }

    topic_str = "a/b";
    try {
        topic_str = ds.Get<std::string>();
        if (topic_str.empty()) {
            topic_str = "a/b";
        }
    } catch (...) {
        topic_str = "a/b";
    }

    publish->topic_name = topic_str.c_str();
    publish->qos = qos;
    publish->retain = 0;
    publish->duplicate = 0;

    /* packet_id is compared by WaitType against the wire packet_id; give the
     * fuzzer full control so it can line up a matching id on a wrong type. */
    word16 pid = 1;
    try {
        pid = ds.Get<uint16_t>();
    } catch (...) {
        pid = 1;
    }
    if (pid == 0) pid = 1;
    publish->packet_id = pid;

#ifdef WOLFMQTT_V5
    publish->protocol_level = client->protocol_level;
#endif

    /* small payload so encode succeeds and we proceed to the ack-wait */
    static byte payload[8] = { 'h','e','l','l','o','!','!','!' };
    publish->buffer = payload;
    publish->total_len = sizeof(payload);

    /* This drives: Publish_ex -> (encode/write ok) -> WaitType(&publish->resp,
     * PUBLISH_ACK/REC, packet_id) -> MqttPacket_Read (from recv_stream) ->
     * DecodePacket. If the wire type matched is larger than MqttPublishResp,
     * the protocol_level / packet_id write runs past the heap resp object. */
    (void)MqttClient_Publish_ex(client, publish, nullptr);

#ifdef WOLFMQTT_V5
    if (publish->resp.props != nullptr) {
        MqttClient_PropsFree(publish->resp.props);
    }
    if (publish->props != nullptr) {
        MqttClient_PropsFree(publish->props);
    }
#endif

    delete publish;
}

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    fuzzing::datasource::Datasource ds(data, size);

    try {
        PubFuzzer fuzzer(ds);
        if (!fuzzer.Initialize()) {
            return 0;
        }
        fuzzer.Run();
    } catch (...) {
        /* Datasource exhaustion etc. — not a finding. */
    }

    return 0;
}
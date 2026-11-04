#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include <fuzzing/datasource/datasource.hpp>
#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>
#include <optional>

/*
 * Sibling-bug harness for the heap-buffer-overflow in MqttClient_DecodePacket
 * reached via MqttClient_Unsubscribe -> MqttClient_WaitType -> MqttClient_HandlePacket.
 *
 * Root cause: MqttClient_DecodePacket is handed client->rx_buf (a fixed-size
 * allocation) with client->packet.buf_len taken from what MqttPacket_Read
 * returned, but the decode routines (MqttDecode_* / MqttDecode_FixedHeader)
 * trust the remaining-length field and type-specific lengths inside the packet.
 * When those internal lengths exceed the actual bytes present in rx_buf, the
 * decode path writes/reads past the buffer. The reference PoC drives this via
 * Unsubscribe; here we drive the SAME parsed state through several sibling
 * entry points (Ping, Subscribe, Publish, Connect, Unsubscribe) all of which
 * funnel into MqttClient_WaitType -> MqttClient_DecodePacket, exercising
 * different packet_type switch arms and different decode routines.
 *
 * The recorded PoC bytes become the simulated network input fed back through
 * our recv() callback, exactly as the reference harness does, so the seed stays
 * valid. We explore BEFORE the anchored Unsubscribe call by first running the
 * other WaitType-reaching entry points on the same bytes.
 */

/* A generous rx/tx buffer; the point of interest is the overflow inside decode,
 * not an allocation-sizing bug of our own making. Keep it modest so overflows
 * past buf_len remain detectable by ASan. */
#define FUZZ_BUF_SIZE 1024

namespace {

struct NetState {
    const uint8_t* data;
    size_t size;
    size_t pos;
};

static int fuzz_connect(void* ctx, const char* host, word16 port, int tmo) {
    (void)ctx; (void)host; (void)port; (void)tmo;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* ctx, byte* buf, int buf_len, int tmo) {
    (void)tmo;
    NetState* ns = static_cast<NetState*>(ctx);
    if (ns == nullptr || buf == nullptr || buf_len <= 0) {
        return MQTT_CODE_ERROR_NETWORK;
    }
    if (ns->pos >= ns->size) {
        /* no more data -> emulate closed/empty socket */
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t avail = ns->size - ns->pos;
    size_t n = (size_t)buf_len < avail ? (size_t)buf_len : avail;
    memcpy(buf, ns->data + ns->pos, n);
    ns->pos += n;
    return (int)n;
}

static int fuzz_write(void* ctx, const byte* buf, int buf_len, int tmo) {
    (void)ctx; (void)buf; (void)tmo;
    /* pretend the whole write succeeded so client state advances to WAIT */
    return buf_len;
}

static int fuzz_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

/* Oracle: decode routines must never report success with a decoded length that
 * exceeds the input buffer we gave them. We can check a simple invariant on the
 * raw decode entry points as an added, sanitizer-independent relation. */
static void check_decode_num_oracle(const uint8_t* data, size_t size) {
    if (size < 2) return;
    word16 v = 0;
    int rc = MqttDecode_Num(const_cast<byte*>(data), &v);
    if (rc > 0) {
        /* MqttDecode_Num must consume exactly 2 bytes and the value is just a
         * big-endian read. Reconstruct and compare. */
        word16 expect = (word16)((data[0] << 8) | data[1]);
        if (v != expect) {
            fprintf(stderr,
                "[oracle:decode_num] MqttDecode_Num mismatch: got %u expected %u\n",
                (unsigned)v, (unsigned)expect);
            std::abort();
        }
        if (rc != 2) {
            fprintf(stderr,
                "[oracle:decode_num] MqttDecode_Num returned len %d not 2\n", rc);
            std::abort();
        }
    }
}

/* Oracle: Vbi round-trip. Encode then decode must yield the same value within
 * the valid 4-byte VBI range. */
static void check_vbi_oracle(const uint8_t* data, size_t size) {
    if (size < 4) return;
    word32 x = ((word32)data[0] << 24) | ((word32)data[1] << 16) |
               ((word32)data[2] << 8)  | (word32)data[3];
    /* VBI can only encode up to 268435455 */
    x &= 0x0FFFFFFF;
    byte tmp[8];
    memset(tmp, 0, sizeof(tmp));
    int enc = MqttEncode_Vbi(tmp, x);
    if (enc > 0 && enc <= (int)sizeof(tmp)) {
        word32 back = 0;
        int dec = MqttDecode_Vbi(tmp, &back, (word32)enc);
        if (dec > 0) {
            if (back != x) {
                fprintf(stderr,
                    "[oracle:vbi] round-trip mismatch: in=%u out=%u\n",
                    (unsigned)x, (unsigned)back);
                std::abort();
            }
            if (dec != enc) {
                fprintf(stderr,
                    "[oracle:vbi] length mismatch: enc=%d dec=%d\n", enc, dec);
                std::abort();
            }
        }
    }
}

class Driver {
public:
    Driver(const uint8_t* data, size_t size)
        : data_(data), size_(size) {
        memset(&client_, 0, sizeof(client_));
        memset(&net_, 0, sizeof(net_));
        tx_buf_ = static_cast<byte*>(calloc(1, FUZZ_BUF_SIZE));
        rx_buf_ = static_cast<byte*>(calloc(1, FUZZ_BUF_SIZE));
    }

    ~Driver() {
        free(tx_buf_);
        free(rx_buf_);
    }

    bool valid() const { return tx_buf_ && rx_buf_; }

    bool init() {
        net_.connect = fuzz_connect;
        net_.read = fuzz_recv;
        net_.write = fuzz_write;
        net_.disconnect = fuzz_disconnect;
        net_.context = &netstate_;

        int rc = MqttClient_Init(&client_, &net_, nullptr,
                                 tx_buf_, FUZZ_BUF_SIZE,
                                 rx_buf_, FUZZ_BUF_SIZE,
                                 1000 /* cmd_timeout_ms */);
        if (rc != MQTT_CODE_SUCCESS) {
            return false;
        }
        client_.ctx = this;
#ifdef WOLFMQTT_V5
        client_.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        return true;
    }

    /* Point the recv() callback at a fresh view of the fuzz payload so each
     * entry point sees the same packet bytes. */
    void arm_recv() {
        netstate_.data = data_;
        netstate_.size = size_;
        netstate_.pos  = 0;
    }

    MqttClient* client() { return &client_; }

private:
    const uint8_t* data_;
    size_t size_;
    MqttClient client_;
    MqttNet net_;
    NetState netstate_{};
    byte* tx_buf_ = nullptr;
    byte* rx_buf_ = nullptr;
};

} /* namespace */

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 4) {
        return 0;
    }

    /* ---- sanitizer-independent oracles on the low-level decoders ---- */
    check_decode_num_oracle(data, size);
    check_vbi_oracle(data, size);

    Driver drv(data, size);
    if (!drv.valid() || !drv.init()) {
        return 0;
    }

    MqttClient* client = drv.client();

    /* Reusable topic storage (must outlive the calls below). */
    static const char* kTopic = "a/b";

    /*
     * EXPLORE FIRST: run sibling entry points that all route into
     * MqttClient_WaitType -> MqttClient_HandlePacket -> MqttClient_DecodePacket.
     * Each re-arms the simulated socket with the SAME bytes, so the decode path
     * sees the identical attacker-controlled packet but through a different
     * switch arm / wait_type and a different decode routine. These exercise
     * code the reference (Unsubscribe-only) PoC never reached first.
     */

    /* 1) Ping: minimal object, drives WaitType expecting PINGRESP. */
    {
        MqttPing ping;
        memset(&ping, 0, sizeof(ping));
        drv.arm_recv();
        (void)MqttClient_Ping_ex(client, &ping);
    }

    /* 2) Subscribe: exercises SUBSCRIBE_ACK decode arm. */
    {
        MqttSubscribe sub;
        MqttTopic topics[1];
        memset(&sub, 0, sizeof(sub));
        memset(topics, 0, sizeof(topics));
        topics[0].topic_filter = kTopic;
        topics[0].qos = MQTT_QOS_0;
        sub.packet_id = (word16)((data[0] << 8) | data[1]);
        sub.topic_count = 1;
        sub.topics = topics;
        drv.arm_recv();
        (void)MqttClient_Subscribe(client, &sub);
    }

    /* 3) Publish: exercises PUBLISH / PUBLISH_ACK / payload-read arms. */
    {
        MqttPublish pub;
        memset(&pub, 0, sizeof(pub));
        pub.packet_id = (word16)((data[2] << 8) | data[3]);
        pub.topic_name = kTopic;
        pub.topic_name_len = (word16)strlen(kTopic);
        pub.qos = MQTT_QOS_1;
        pub.buffer = nullptr;
        pub.buffer_len = 0;
        pub.total_len = 0;
        drv.arm_recv();
        (void)MqttClient_Publish_ex(client, &pub, nullptr);
    }

    /* 4) Connect: exercises CONNECT_ACK decode arm. */
    {
        MqttConnect conn;
        memset(&conn, 0, sizeof(conn));
        conn.keep_alive_sec = 60;
        conn.clean_session = 1;
        conn.client_id = "fuzz";
#ifdef WOLFMQTT_V5
        conn.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif
        drv.arm_recv();
        (void)MqttClient_Connect(client, &conn);
    }

    /*
     * ANCHOR LAST: reproduce the exact reported path. The recorded PoC was
     * shaped for the Unsubscribe route, so this is where the known crash site
     * is reached on the vulnerable build; on a fixed build everything above has
     * already run and contributed coverage.
     */
    {
        MqttUnsubscribe unsub;
        MqttTopic topics[1];
        memset(&unsub, 0, sizeof(unsub));
        memset(topics, 0, sizeof(topics));
        topics[0].topic_filter = kTopic;
        topics[0].qos = MQTT_QOS_0;
        unsub.packet_id = (word16)((data[0] << 8) | data[1]);
        unsub.topic_count = 1;
        unsub.topics = topics;
        drv.arm_recv();
        (void)MqttClient_Unsubscribe(client, &unsub);
    }

    return 0;
}
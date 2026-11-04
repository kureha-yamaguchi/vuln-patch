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

/* Harness H4: MQTT v5 PUBLISH with properties, driven straight into the
 * public MqttDecode_Publish decoder.  The PUBLISH container (fixed header,
 * remaining-length VBI, topic length + topic, optional packet id,
 * properties-length VBI, properties) is built here.  The fuzzer owns the
 * topic length, the remaining length, props_len and the property bytes. */

static int stub_connect(void *ctx, const char *host, word16 port, int timeout_ms)
{
    (void)ctx; (void)host; (void)port; (void)timeout_ms;
    return MQTT_CODE_SUCCESS;
}
static int stub_read(void *ctx, byte *buf, int buf_len, int timeout_ms)
{
    (void)ctx; (void)buf; (void)buf_len; (void)timeout_ms;
    return MQTT_CODE_ERROR_NETWORK;
}
static int stub_write(void *ctx, const byte *buf, int buf_len, int timeout_ms)
{
    (void)ctx; (void)buf; (void)timeout_ms;
    return buf_len;
}
static int stub_disconnect(void *ctx)
{
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

static MqttClient g_client;
static MqttNet g_net;
static byte g_tx[1024];
static byte g_rx[1024];

static void init_once(void)
{
    static bool done = false;
    if (done) return;
    done = true;
    memset(&g_client, 0, sizeof(g_client));
    memset(&g_net, 0, sizeof(g_net));
    g_net.connect = stub_connect;
    g_net.read = stub_read;
    g_net.write = stub_write;
    g_net.disconnect = stub_disconnect;
    g_net.context = nullptr;
    /* Initialises internal state (e.g. property pool locks) */
    (void)MqttClient_Init(&g_client, &g_net, nullptr, g_tx, (int)sizeof(g_tx),
                          g_rx, (int)sizeof(g_rx), 100);
}

static inline uint32_t rd32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 12 || size > 65536) return 0;
    init_once();

    const uint8_t flags     = data[0];
    const uint8_t mode      = data[1];
    const uint16_t tlen     = (uint16_t)((data[2] << 8) | data[3]);
    uint32_t props_len      = rd32(data + 4) & 0x0FFFFFFFu; /* full VBI range */
    uint32_t raw_remain     = rd32(data + 8) & 0x0FFFFFFFu;
    const uint8_t *rest     = data + 12;
    size_t rest_len         = size - 12;

    const uint8_t qos = (flags >> 1) & 0x3;

    std::vector<uint8_t> body;
    body.reserve(rest_len + 16);

    /* Topic length field: fuzzer-owned, unclamped */
    body.push_back((uint8_t)(tlen >> 8));
    body.push_back((uint8_t)(tlen & 0xFF));
    size_t topic_copy;
    if (mode & 0x04) {
        /* Let the actual topic byte count diverge from the declared length */
        topic_copy = rest_len ? (rest[0] % (rest_len + 1)) : 0;
        if (topic_copy > rest_len) topic_copy = rest_len;
    } else {
        topic_copy = tlen < rest_len ? tlen : rest_len;
    }
    body.insert(body.end(), rest, rest + topic_copy);
    rest += topic_copy; rest_len -= topic_copy;

    if (qos > 0) {
        for (int i = 0; i < 2; i++) {
            if (rest_len) { body.push_back(*rest++); rest_len--; }
            else body.push_back(0);
        }
    }

    /* Properties length VBI */
    if (mode & 0x02) {
        props_len = (uint32_t)rest_len; /* consistent length, bad contents */
    }
    byte vbi[8];
    int vlen = MqttEncode_Vbi(vbi, props_len);
    if (vlen <= 0 || vlen > 4) return 0;
    body.insert(body.end(), vbi, vbi + vlen);

    /* Property bytes + payload */
    body.insert(body.end(), rest, rest + rest_len);

    uint32_t remain = (mode & 0x01) ? raw_remain : (uint32_t)body.size();
    if (remain > 0x0FFFFFFFu) remain = 0x0FFFFFFFu;

    byte rl[8];
    int rlen = MqttEncode_Vbi(rl, remain);
    if (rlen <= 0 || rlen > 4) return 0;

    const size_t total = 1 + (size_t)rlen + body.size();
    /* exact-size heap buffer so ASan catches any over-read */
    byte *pkt = (byte *)malloc(total);
    if (!pkt) return 0;
    pkt[0] = (byte)(0x30 | (flags & 0x0F));
    memcpy(pkt + 1, rl, (size_t)rlen);
    if (!body.empty())
        memcpy(pkt + 1 + rlen, body.data(), body.size());

    MqttPublish publish;
    memset(&publish, 0, sizeof(publish));
#ifdef WOLFMQTT_V5
    publish.protocol_level = 5; /* MQTT v5 so the properties block is parsed */
#endif

    int rc = MqttDecode_Publish(pkt, (int)total, &publish);

    if (rc >= 0 && (size_t)rc <= total && publish.topic_name != nullptr) {
        const byte *tp = (const byte *)publish.topic_name;
        if (tp < pkt || tp + publish.topic_name_len > pkt + total) {
            fprintf(stderr,
                    "[oracle:publish-topic-oob] topic (len %u) outside packet of %zu bytes, rc=%d\n",
                    (unsigned)publish.topic_name_len, total, rc);
            std::abort();
        }
    }

#ifdef WOLFMQTT_V5
    if (publish.props) {
        MqttProps_Free(publish.props);
        publish.props = nullptr;
    }
#endif

    free(pkt);
    return 0;
}
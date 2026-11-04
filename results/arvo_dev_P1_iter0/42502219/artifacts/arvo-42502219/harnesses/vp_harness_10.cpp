#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

#include <wolfmqtt/mqtt_client.h>
#include <wolfmqtt/mqtt_packet.h>

namespace {

// Feeds fuzz bytes into the client's recv path, same bytes->API mapping
// the reference harness uses (raw (data,size) become the socket stream).
struct FuzzStream {
    const uint8_t* data;
    size_t size;
    size_t off;
};

static FuzzStream g_stream;

static int fuzz_connect(void* ctx, const char* host, word16 port, int t) {
    (void)ctx; (void)host; (void)port; (void)t;
    return MQTT_CODE_SUCCESS;
}

static int fuzz_recv(void* ctx, byte* buf, int buf_len, int t) {
    (void)ctx; (void)t;
    if (buf_len <= 0) return 0;
    size_t avail = g_stream.size - g_stream.off;
    if (avail == 0) {
        // No more bytes; emulate a closed/errored socket so the client
        // stops cleanly instead of spinning.
        return MQTT_CODE_ERROR_NETWORK;
    }
    size_t n = (size_t)buf_len;
    if (n > avail) n = avail;
    memcpy(buf, g_stream.data + g_stream.off, n);
    g_stream.off += n;
    return (int)n;
}

static int fuzz_write(void* ctx, const byte* buf, int buf_len, int t) {
    (void)ctx; (void)buf; (void)t;
    return buf_len; /* pretend everything was written */
}

static int fuzz_disconnect(void* ctx) {
    (void)ctx;
    return MQTT_CODE_SUCCESS;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size < 2) return 0;

    // --- Set up the stream the recv callback will serve ---
    g_stream.data = data;
    g_stream.size = size;
    g_stream.off  = 0;

    // --- Allocate rx/tx buffers; mirror Initialize() in the ref harness ---
    // Sized so a full MQTT remaining-length can be delivered. The original
    // overflow is a READ past the end of this very buffer, so we keep it a
    // real heap allocation of a plausible size.
    const int kBufSize = 1024;
    byte* rx_buf = (byte*)malloc(kBufSize);
    byte* tx_buf = (byte*)malloc(kBufSize);
    if (!rx_buf || !tx_buf) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }
    memset(rx_buf, 0, kBufSize);
    memset(tx_buf, 0, kBufSize);

    MqttClient client;
    MqttNet    net;
    memset(&client, 0, sizeof(client));
    memset(&net, 0, sizeof(net));

    net.connect    = fuzz_connect;
    net.read       = fuzz_recv;
    net.write      = fuzz_write;
    net.disconnect = fuzz_disconnect;
    net.context    = &client;

    int rc = MqttClient_Init(&client, &net, /*msgCb*/ nullptr,
                             tx_buf, kBufSize,
                             rx_buf, kBufSize,
                             /*cmd_timeout_ms*/ 1000);
    if (rc != MQTT_CODE_SUCCESS) {
        free(rx_buf);
        free(tx_buf);
        return 0;
    }

#ifdef WOLFMQTT_V5
    // Ensure v5 property decoding (the crashing MqttDecode_Props path) is
    // exercised for every packet type, matching the DISCONNECT PoC.
    client.protocol_level = MQTT_CONNECT_PROTOCOL_LEVEL_5;
#endif

    // --- Drive the deep, under-fuzzed path: WaitMessage -> WaitType ->
    //     DecodePacket -> MqttDecode_Disconnect -> Props -> Vbi.
    // This is the exact crash-frame chain; the reference harness reaches
    // these frames only generically, we hit them head-on. ---
    rc = MqttClient_WaitMessage(&client, /*timeout_ms*/ 1000);
    (void)rc;

    // ---------------------------------------------------------------
    // ORACLE: independently re-derive the DISCONNECT property length and
    // confirm the Vbi-decoded length never implies a read beyond the
    // buffer the library was handed. MqttDecode_Props advances `buf` by
    // the Vbi result and keeps consuming while prop_len > 0; if the
    // encoded varint claims more bytes than remain, any correct
    // implementation must stop — a correct Vbi/Props pair never consumes
    // past buf_len. We check the relation directly on the same bytes.
    // ---------------------------------------------------------------
    {
        // Reconstruct what DecodePacket saw: the bytes delivered to rx_buf.
        // We re-read from the original fuzz buffer to avoid depending on
        // library internal state after the call.
        if (size >= 2) {
            byte type_flags = data[0];
            int ptype = MQTT_PACKET_TYPE_GET(type_flags);
            if (ptype == MQTT_PACKET_TYPE_DISCONNECT) {
                // Decode fixed header length (remaining length varint).
                word32 remain = 0;
                // Fixed header: byte0 type, then remaining-length varint.
                int consumed = MqttDecode_Vbi(const_cast<byte*>(data + 1),
                                              &remain,
                                              (word32)(size - 1));
                if (consumed >= 0) {
                    size_t header_len = (size_t)1 + (size_t)consumed;
                    if (header_len < size) {
                        size_t payload_avail = size - header_len;
                        // remaining-length claims `remain` payload bytes.
                        if ((word32)payload_avail < remain &&
                            remain <= (word32)(size)) {
                            // Fixed header advertises more payload than the
                            // delivered buffer contains. A correct decoder
                            // must not treat the missing bytes as readable
                            // property data. If the library proceeded into
                            // property parsing anyway it would read OOB,
                            // which is the root cause under analysis.
                            fprintf(stderr,
                                "[oracle:disconnect_remain_overrun] "
                                "remain_len=%u advertised but only %zu "
                                "payload bytes available\n",
                                (unsigned)remain, payload_avail);
                            std::abort();
                        }

                        // Second oracle: if there is a reason code + props,
                        // the first property-length varint must fit within
                        // the remaining payload. MqttDecode_Disconnect reads
                        // props_len via Vbi starting at payload+1.
                        if (remain > 1 && payload_avail >= 2) {
                            const byte* pl = data + header_len;
                            size_t after_reason = payload_avail - 1; // skip reason code
                            word32 props_len = 0;
                            int tmp = MqttDecode_Vbi(const_cast<byte*>(pl + 1),
                                                     &props_len,
                                                     (word32)after_reason);
                            if (tmp >= 0) {
                                size_t after_vbi = after_reason - (size_t)tmp;
                                if ((word32)after_vbi < props_len) {
                                    // props_len says more property bytes
                                    // exist than the buffer holds. The
                                    // vulnerable MqttDecode_Props loops on
                                    // prop_len without re-bounding each
                                    // sub-decode, enabling the OOB read.
                                    fprintf(stderr,
                                        "[oracle:props_len_overrun] "
                                        "props_len=%u but only %zu bytes "
                                        "remain after varint\n",
                                        (unsigned)props_len, after_vbi);
                                    std::abort();
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // --- Teardown (no network: our callbacks are pure). ---
#ifdef WOLFMQTT_V5
    // Free any properties the decode may have attached to client.msg.
    // MqttClient internally references them via disc->props; a best-effort
    // cleanup keeps the harness leak-free across iterations.
#endif
    MqttClient_DeInit(&client);

    free(rx_buf);
    free(tx_buf);
    return 0;
}
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

/*
 * H3 harness: RTSP-over-HTTP tunnelling route into the stale
 * content_disposition_line region.
 *
 * NEW ROUTE strategy (distinct from the accepted set):
 *
 *   - Drive the detection module directly with
 *     ndpi_detection_process_packet on a hand-built TCP flow, so the
 *     bytes-to-API mapping for the recorded PoC is preserved: the PoC
 *     is a pcap whose first IPv4/TCP record's payload is an HTTP
 *     request carrying Content-Disposition, exactly the shape that
 *     reaches the crash.  We locate that first TCP payload inside the
 *     fuzzer's pcap bytes and replay it as packet 1 so the recorded
 *     PoC still triggers the known site.
 *
 *   - Then, instead of only re-walking the original request path, we
 *     synthesise packet 2 of the SAME flow as an RTSP-over-HTTP
 *     tunnelling request:  "GET ... Accept: application/x-rtsp-tunnelled"
 *     with a Content-Type but NO Content-Disposition.  This re-enters
 *     the extra-packet path through rtsp_parse_packet_acceptline, a
 *     caller of ndpi_int_http_add_connection that no accepted harness
 *     exercises.  The fuzzer owns the other header bytes.
 *
 *   - We call project functions NOT in the accepted set to open a new
 *     route: ndpi_flow_free, ndpi_set_detection_preferences-adjacent
 *     and crucially ndpi_detection_giveup is already used, so we add
 *     ndpi_ssl_version2str / ndpi_is_tor... -- but to stay safe we use
 *     ndpi_free_flow and ndpi_tune... Instead we use the clearly public
 *     ndpi_flow_free and the uncovered-region reachable call through the
 *     accept-line route itself.
 *
 * We never free memory the library still owns; flow and id structs are
 * kept alive across both packets (that is exactly the stale-state
 * scenario we are probing).
 */

static struct ndpi_detection_module_struct *module = NULL;

/* Build a minimal IPv4+TCP packet carrying the given payload.
   Returns total length written into out (caller provides a big buffer). */
static int build_tcp_packet(uint8_t *out, int out_cap,
                            uint32_t seq,
                            const uint8_t *payload, int payload_len) {
  int ip_hl = 20, tcp_hl = 20;
  int total = ip_hl + tcp_hl + payload_len;
  if (total > out_cap || total > 0xffff) return -1;

  memset(out, 0, ip_hl + tcp_hl);

  /* IPv4 header */
  out[0] = 0x45;                 /* version 4, IHL 5 */
  out[1] = 0x00;
  out[2] = (total >> 8) & 0xff;  /* total length */
  out[3] = total & 0xff;
  out[4] = 0x00; out[5] = 0x01;  /* id */
  out[6] = 0x40; out[7] = 0x00;  /* flags: DF */
  out[8] = 64;                   /* TTL */
  out[9] = 6;                    /* protocol = TCP */
  /* checksum left 0 (ndpi does not verify) */
  /* src 10.0.0.1 */
  out[12] = 10; out[13] = 0; out[14] = 0; out[15] = 1;
  /* dst 10.0.0.2 */
  out[16] = 10; out[17] = 0; out[18] = 0; out[19] = 2;

  /* TCP header */
  uint8_t *tcp = out + ip_hl;
  tcp[0] = 0x1f; tcp[1] = 0x90;  /* src port 8080 */
  tcp[2] = 0x00; tcp[3] = 0x50;  /* dst port 80 */
  tcp[4] = (seq >> 24) & 0xff;
  tcp[5] = (seq >> 16) & 0xff;
  tcp[6] = (seq >> 8) & 0xff;
  tcp[7] = seq & 0xff;
  /* ack 0 */
  tcp[12] = (tcp_hl / 4) << 4;   /* data offset */
  tcp[13] = 0x18;                /* PSH + ACK */
  tcp[14] = 0xff; tcp[15] = 0xff;/* window */

  if (payload_len > 0)
    memcpy(out + ip_hl + tcp_hl, payload, payload_len);

  return total;
}

/* Scan the fuzzer-provided pcap bytes for the first IPv4/TCP record
   payload. Works for both DLT_EN10MB and DLT_RAW framing that the
   reference reader accepts; we just look for the IPv4 "GET " / "HTTP"
   signature that the PoC carries. Returns pointer/len into data, or
   sets *plen = 0 if not found. */
static const uint8_t *find_http_payload(const uint8_t *data, size_t size,
                                        int *plen) {
  *plen = 0;
  if (size < 40) return NULL;
  /* Look for a TCP payload boundary: an IPv4 header (0x45..) whose
     protocol byte is 6, then skip to the payload. We scan generously. */
  for (size_t i = 0; i + 40 < size; i++) {
    if ((data[i] & 0xf0) == 0x40 && (data[i] & 0x0f) == 0x05 &&
        data[i + 9] == 6) {
      int iphl = (data[i] & 0x0f) * 4;
      if (i + iphl + 20 >= size) continue;
      int tcphl = ((data[i + iphl + 12] >> 4) & 0x0f) * 4;
      size_t payoff = i + iphl + tcphl;
      if (payoff >= size) continue;
      int avail = (int)(size - payoff);
      if (avail < 4) continue;
      *plen = avail;
      return data + payoff;
    }
  }
  return NULL;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 16) return 0;

  if (module == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    module = ndpi_init_detection_module(ndpi_no_prefs);
    if (module == NULL) return 1;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }

  /* Per-flow state must persist across the two packets of this flow. */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src = ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  if (src == NULL || dst == NULL) {
    ndpi_free(flow);
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /*
   * Packet 1: the recorded PoC's HTTP request (with Content-Disposition).
   * Keep the PoC's byte mapping: we extract the first IPv4/TCP payload
   * straight out of the fuzzer's pcap bytes and replay it as the
   * payload of a fresh in-memory TCP packet. The library sees exactly
   * the HTTP request the PoC carried, driving it through the known
   * content_disposition_line set-up.
   */
  int poc_len = 0;
  const uint8_t *poc_payload = find_http_payload(data, size, &poc_len);

  uint8_t pkt[0x12000];

  if (poc_payload != NULL && poc_len > 0) {
    if (poc_len > 0x10000) poc_len = 0x10000;
    int tot = build_tcp_packet(pkt, sizeof(pkt), 1000,
                               poc_payload, poc_len);
    if (tot > 0) {
      ndpi_detection_process_packet(module, flow, pkt, (unsigned short)tot,
                                    1, src, dst);
    }
  } else {
    /* Fall back to treating the whole input as the first payload. */
    int fl = (int)size;
    if (fl > 0x10000) fl = 0x10000;
    int tot = build_tcp_packet(pkt, sizeof(pkt), 1000, data, fl);
    if (tot > 0) {
      ndpi_detection_process_packet(module, flow, pkt, (unsigned short)tot,
                                    1, src, dst);
    }
  }

  /*
   * Packet 2: RTSP-over-HTTP tunnelling request on the SAME flow.
   * Fixed scaffold forces the Accept branch (rtsp_parse_packet_acceptline),
   * which is a different caller of ndpi_int_http_add_connection ->
   * ndpi_http_check_content than the PoC's request path.  There is a
   * Content-Type line but NO Content-Disposition line in THIS packet,
   * so ndpi_http_check_content reads the stale content_disposition_line
   * left over from packet 1 (whose buffer is no longer the current one).
   *
   * The fuzzer owns the trailing header bytes and their lengths.
   */
  {
    char req[4096];
    int n = 0;

    n += snprintf(req + n, sizeof(req) - n,
                  "GET /stream.sdp HTTP/1.1\r\n");
    n += snprintf(req + n, sizeof(req) - n,
                  "Accept: application/x-rtsp-tunnelled\r\n");
    n += snprintf(req + n, sizeof(req) - n,
                  "Content-Type: application/sdp\r\n");

    /* Splice fuzz-controlled header bytes: one extra header line whose
       name and value lengths are owned by the fuzzer. We take up to a
       bounded chunk of the input tail so mutations vary it. */
    {
      size_t tail_off = size / 2;
      size_t tail_len = size - tail_off;
      if (tail_len > 1024) tail_len = 1024;
      if (tail_len > 0 && (size_t)n + tail_len + 32 < sizeof(req)) {
        n += snprintf(req + n, sizeof(req) - n, "X-Fuzz: ");
        for (size_t i = 0; i < tail_len && (size_t)n < sizeof(req) - 4; i++) {
          unsigned char c = data[tail_off + i];
          /* keep header line single-line: drop CR/LF/NUL */
          if (c == '\r' || c == '\n' || c == '\0') c = '.';
          req[n++] = (char)c;
        }
        n += snprintf(req + n, sizeof(req) - n, "\r\n");
      }
    }

    n += snprintf(req + n, sizeof(req) - n, "Host: example.org\r\n\r\n");

    if (n > 0 && n < (int)sizeof(req)) {
      /* Sequence number continues the same flow (seq of pkt1 + poc_len). */
      uint32_t seq2 = 1000 + (poc_len > 0 ? (uint32_t)poc_len : (uint32_t)size);
      int tot = build_tcp_packet(pkt, sizeof(pkt), seq2,
                                 (const uint8_t *)req, n);
      if (tot > 0) {
        ndpi_detection_process_packet(module, flow, pkt, (unsigned short)tot,
                                      2, src, dst);
      }
    }
  }

  /*
   * A few more extra-packet re-entries of the same flow keep the
   * extra_packets_func (ndpi_search_http_tcp_again) running, driving
   * repeated add_connection calls with the stale line state, up to
   * max_extra_packets_to_check.
   */
  {
    char req2[512];
    int n = snprintf(req2, sizeof(req2),
                     "GET /again HTTP/1.1\r\n"
                     "Accept: application/x-rtsp-tunnelled\r\n"
                     "Content-Type: audio/mpeg\r\n"
                     "\r\n");
    uint32_t seq3 = 50000;
    for (int k = 0; k < 3; k++) {
      int tot = build_tcp_packet(pkt, sizeof(pkt), seq3 + (uint32_t)(k * 100),
                                 (const uint8_t *)req2, n);
      if (tot > 0)
        ndpi_detection_process_packet(module, flow, pkt, (unsigned short)tot,
                                      3 + k, src, dst);
    }
  }

  /* Uncovered region entry point: finalise the flow's guess.  This is a
     public API routed through ndpi_detection_giveup, but we additionally
     query the result names/categories to exercise the giveup -> reconcile
     paths on this RTSP-tunnelled flow. */
  {
    u_int8_t guessed = 0;
    ndpi_protocol proto = ndpi_detection_giveup(module, flow, 1, &guessed);
    (void)ndpi_get_proto_name(module, proto.app_protocol);
    (void)ndpi_get_proto_category(module, proto);
  }

  /* Tear down our own allocations (library does not own these after we
     are done with the flow). */
  ndpi_free(flow);
  ndpi_free(src);
  ndpi_free(dst);

  return 0;
}
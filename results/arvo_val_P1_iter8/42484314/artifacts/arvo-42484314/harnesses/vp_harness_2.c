#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

/* We drive the real nDPI detection engine on a crafted TCP/HTTP flow.
 * Route (H3): build a plain HTTP GET request as the first packet so
 * ndpi_check_http_tcp advances the http_stage and ndpi_int_http_add_connection
 * installs extra_packets_func = ndpi_search_http_tcp_again. Then we feed
 * further packets on the SAME flow through the PUBLIC ndpi_process_extra_packet
 * entry point (not reached by existing harnesses) so the extra-packet re-entry
 * re-runs add_connection/check_content over possibly stale content_line
 * pointers. Finally we call ndpi_detection_giveup (not yet exercised).
 */

static struct ndpi_detection_module_struct *g_ndpi = NULL;

static void ensure_init(void) {
  if(g_ndpi) return;
  g_ndpi = ndpi_init_detection_module();
  if(!g_ndpi) return;
  NDPI_PROTOCOL_BITMASK all;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(g_ndpi, &all);
  ndpi_finalize_initalization(g_ndpi);
}

/* Build a minimal IPv4 + TCP packet carrying 'payload' (payload_len bytes).
 * Returns total length written to 'out' (caller provides large enough buffer).
 */
static unsigned short build_tcp_packet(uint8_t *out, size_t out_cap,
                                       const uint8_t *payload, size_t payload_len,
                                       uint16_t sport, uint16_t dport,
                                       uint32_t saddr, uint32_t daddr) {
  const size_t ip_hdr_len = 20;
  const size_t tcp_hdr_len = 20;
  if(out_cap < ip_hdr_len + tcp_hdr_len + payload_len) {
    /* clamp payload */
    if(out_cap < ip_hdr_len + tcp_hdr_len) return 0;
    payload_len = out_cap - ip_hdr_len - tcp_hdr_len;
  }
  size_t total = ip_hdr_len + tcp_hdr_len + payload_len;
  memset(out, 0, ip_hdr_len + tcp_hdr_len);

  /* IPv4 header */
  out[0] = 0x45;                       /* version 4, ihl 5 */
  out[1] = 0x00;                       /* tos */
  out[2] = (uint8_t)((total >> 8) & 0xff);
  out[3] = (uint8_t)(total & 0xff);    /* total length */
  out[4] = 0x00; out[5] = 0x01;        /* id */
  out[6] = 0x40; out[7] = 0x00;        /* flags/frag (DF) */
  out[8] = 64;                         /* ttl */
  out[9] = 6;                          /* protocol TCP */
  out[10] = 0; out[11] = 0;            /* checksum (ignored) */
  memcpy(&out[12], &saddr, 4);
  memcpy(&out[16], &daddr, 4);

  /* TCP header */
  uint8_t *t = out + ip_hdr_len;
  uint16_t sp = htons(sport), dp = htons(dport);
  memcpy(&t[0], &sp, 2);
  memcpy(&t[2], &dp, 2);
  t[4] = 0; t[5] = 0; t[6] = 0; t[7] = 1;  /* seq */
  t[8] = 0; t[9] = 0; t[10] = 0; t[11] = 0;/* ack */
  t[12] = 0x50;                            /* data offset 5 */
  t[13] = 0x18;                            /* flags PSH|ACK */
  t[14] = 0xff; t[15] = 0xff;              /* window */
  t[16] = 0; t[17] = 0;                    /* checksum */
  t[18] = 0; t[19] = 0;                    /* urgent */

  if(payload_len)
    memcpy(out + ip_hdr_len + tcp_hdr_len, payload, payload_len);

  return (unsigned short)total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ensure_init();
  if(!g_ndpi) return 0;

  /* Carve: first byte selects how many extra fuzzed payloads to splice in,
   * the rest is the fuzzer-owned payload material for subsequent packets. */
  if(size < 2) return 0;
  unsigned n_extra = (data[0] & 0x07);     /* 0..7 extra packets */
  const uint8_t *fuzz = data + 1;
  size_t fuzz_len = size - 1;

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if(!flow) return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src = ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  if(!src || !dst) {
    if(src) ndpi_free(src);
    if(dst) ndpi_free(dst);
    ndpi_flow_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  uint32_t saddr = htonl(0x0a000001);
  uint32_t daddr = htonl(0x0a000002);
  uint16_t sport = 12345, dport = 80;

  /* Packet buffer is allocated exactly per-packet (ASan can see overflows),
   * and freed after the library consumed it (the library copies what it keeps,
   * but content_line pointers may still dangle - that is the bug we probe). */

  /* ---- Packet 1: a plain HTTP GET request with content-type header ----
   * This drives http_stage advance + ndpi_int_http_add_connection, installing
   * the extra_packets_func re-entry callback. */
  {
    static const char req[] =
      "GET /x HTTP/1.1\r\n"
      "Host: a.b\r\n"
      "Content-Type: application/octet-stream\r\n"
      "Content-Disposition: attachment; filename=foo.exe\r\n"
      "\r\n";
    size_t plen = sizeof(req) - 1;
    size_t cap = 20 + 20 + plen;
    uint8_t *pkt = malloc(cap);
    if(pkt) {
      unsigned short tot = build_tcp_packet(pkt, cap,
                                            (const uint8_t*)req, plen,
                                            sport, dport, saddr, daddr);
      if(tot >= 20) {
        ndpi_detection_process_packet(g_ndpi, flow, pkt, tot,
                                      (u_int64_t)1000, src, dst);
      }
      free(pkt);  /* buffer gone - any retained line pointer now dangles */
    }
  }

  /* ---- Extra packets: feed fuzzer-owned payloads on the SAME flow via the
   * public ndpi_process_extra_packet entry point. This re-enters
   * ndpi_search_http_tcp_again -> ndpi_check_http_tcp -> add_connection ->
   * ndpi_http_check_content over state seeded from the (now-freed) packet 1. */
  {
    size_t off = 0;
    uint64_t ts = 2000;
    for(unsigned i = 0; i < n_extra; i++) {
      /* take a chunk of fuzz bytes for this packet payload */
      size_t remain = (off <= fuzz_len) ? (fuzz_len - off) : 0;
      if(remain == 0) break;
      size_t chunk = remain;
      if(chunk > 1400) chunk = 1400;

      size_t cap = 20 + 20 + chunk;
      uint8_t *pkt = malloc(cap);
      if(!pkt) break;
      unsigned short tot = build_tcp_packet(pkt, cap,
                                            fuzz + off, chunk,
                                            sport, dport, saddr, daddr);
      if(tot >= 20 && flow->check_extra_packets) {
        /* public extra-packet entry point - distinct route */
        ndpi_process_extra_packet(g_ndpi, flow, pkt, tot,
                                  ts, src, dst);
      }
      free(pkt);
      off += chunk;
      ts += 1000;
    }
  }

  /* ---- Also drive a second normal process_packet to exercise the
   * check_extra_packets branch inside ndpi_detection_process_packet. ---- */
  {
    size_t plen = (fuzz_len > 64) ? 64 : fuzz_len;
    if(plen > 0) {
      size_t cap = 20 + 20 + plen;
      uint8_t *pkt = malloc(cap);
      if(pkt) {
        unsigned short tot = build_tcp_packet(pkt, cap,
                                              fuzz, plen,
                                              sport, dport, saddr, daddr);
        if(tot >= 20) {
          ndpi_detection_process_packet(g_ndpi, flow, pkt, tot,
                                        (u_int64_t)9000, src, dst);
        }
        free(pkt);
      }
    }
  }

  /* ---- New route: ndpi_detection_giveup (not yet exercised). ---- */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(g_ndpi, flow, 1, &guessed);
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_flow_free(flow);
  return 0;
}
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>
#include <errno.h>

/* globals the reader_util translation unit expects, mirror reference harness */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

static struct ndpi_detection_module_struct *module = NULL;

/* Build a minimal IPv4 + TCP packet into out (caller-sized buffer).
   src/dst in network order already. Returns total length. */
static int build_ip_tcp(uint8_t *out, int out_cap,
                        uint32_t saddr, uint32_t daddr,
                        uint16_t sport, uint16_t dport,
                        uint32_t seq,
                        const uint8_t *payload, int payload_len) {
  const int iphl = 20;
  const int tcphl = 20;
  int total = iphl + tcphl + payload_len;
  if (total > out_cap) return -1;
  if (total > 0xFFFF) return -1;

  memset(out, 0, iphl + tcphl);

  /* IPv4 header */
  out[0] = 0x45;                      /* version 4, IHL 5 */
  out[1] = 0x00;                      /* tos */
  out[2] = (total >> 8) & 0xff;       /* total length */
  out[3] = total & 0xff;
  out[4] = 0x00; out[5] = 0x01;       /* id */
  out[6] = 0x40; out[7] = 0x00;       /* flags/frag (DF) */
  out[8] = 0x40;                      /* ttl */
  out[9] = 0x06;                      /* protocol = TCP */
  out[10] = 0x00; out[11] = 0x00;     /* checksum (ignored) */
  memcpy(&out[12], &saddr, 4);
  memcpy(&out[16], &daddr, 4);

  /* TCP header at offset 20 */
  uint8_t *t = out + iphl;
  t[0] = (sport >> 8) & 0xff; t[1] = sport & 0xff;
  t[2] = (dport >> 8) & 0xff; t[3] = dport & 0xff;
  uint32_t seqn = htonl(seq);
  memcpy(&t[4], &seqn, 4);            /* seq */
  memset(&t[8], 0, 4);               /* ack */
  t[12] = (tcphl / 4) << 4;          /* data offset */
  t[13] = 0x18;                      /* PSH|ACK */
  t[14] = 0xff; t[15] = 0xff;        /* window */
  t[16] = 0x00; t[17] = 0x00;        /* checksum (ignored) */
  t[18] = 0x00; t[19] = 0x00;        /* urg ptr */

  if (payload_len > 0)
    memcpy(out + iphl + tcphl, payload, payload_len);

  return total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 1) return 0;
  if (size > 60000) size = 60000; /* keep per-input work bounded */

  /* One-time engine init via the direct detection-module API (not the
     workflow/pcap path the reference harness uses). */
  if (module == NULL) {
    module = ndpi_init_detection_module();
    if (module == NULL) return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }

  /* Per-flow state driven directly through ndpi_detection_process_packet.
     Allocate flow + two id structs; these persist across both packets so
     the stage machine and packet->http_method.ptr carry over, exactly the
     stale-pointer situation H5 targets. */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src = ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  if (src == NULL || dst == NULL) {
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    ndpi_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* 5-tuple */
  uint32_t a_addr = htonl(0x0a000001); /* 10.0.0.1 */
  uint32_t b_addr = htonl(0x0a000002); /* 10.0.0.2 */
  uint16_t a_port = 50000;
  uint16_t b_port = 80;

  /* --- Packet 1: single-line truncated HTTP request, no CRLF. --------- */
  /* This gives parsed_lines <= 1, so http_stage = direction+1 and
     packet->http_method.ptr is set to point INTO packet 1's buffer. */
  static const uint8_t req1_payload[] = "GET /abc";
  int p1_payload_len = (int)(sizeof(req1_payload) - 1);

  /* Allocate packet 1 in an exact-size buffer; we free it before packet 2
     so that any pointer the dissector retained into it becomes stale. */
  int p1_cap = 20 + 20 + p1_payload_len;
  uint8_t *pkt1 = (uint8_t *)malloc(p1_cap);
  if (pkt1 == NULL) {
    ndpi_free(src); ndpi_free(dst); ndpi_free(flow);
    return 0;
  }
  int p1_len = build_ip_tcp(pkt1, p1_cap,
                            a_addr, b_addr, a_port, b_port,
                            1000,
                            req1_payload, p1_payload_len);
  if (p1_len > 0) {
    ndpi_detection_process_packet(module, flow,
                                  pkt1, (unsigned short)p1_len,
                                  (u_int64_t)1,  /* tick */
                                  src, dst);
  }

  /* Free packet 1's buffer: any ptr the stage machine kept into it
     (e.g. http_method.ptr = line[0].ptr) is now dangling. */
  free(pkt1);
  pkt1 = NULL;

  /* --- Packet 2: fuzzer-controlled continuation / response. ----------- */
  /* Carve direction from one carved byte, then splice the whole remaining
     fuzz range into the TCP payload so the PoC's HTTP bytes still land in
     the dissector. Direction is the controlling field that decides whether
     packet 2 is seen as the "other side" (stage 2) consulting the retained
     method pointer. Give the fuzzer the full range of it. */
  uint8_t dir_sel = data[0];
  const uint8_t *fuzz_payload = data + 1;
  int fuzz_payload_len = (int)size - 1;
  if (fuzz_payload_len < 0) fuzz_payload_len = 0;

  uint32_t s2, d2;
  uint16_t sp2, dp2;
  if (dir_sel & 1) {
    /* reverse direction (server->client): swapped 5-tuple */
    s2 = b_addr; d2 = a_addr; sp2 = b_port; dp2 = a_port;
  } else {
    /* same direction (client->server continuation) */
    s2 = a_addr; d2 = b_addr; sp2 = a_port; dp2 = b_port;
  }

  int p2_cap = 20 + 20 + fuzz_payload_len;
  uint8_t *pkt2 = (uint8_t *)malloc(p2_cap);
  if (pkt2 != NULL) {
    int p2_len = build_ip_tcp(pkt2, p2_cap,
                              s2, d2, sp2, dp2,
                              2000,
                              fuzz_payload, fuzz_payload_len);
    if (p2_len > 0) {
      /* Drives ndpi_detection_process_packet -> (extra packet path if
         HTTP was detected, else normal) -> ndpi_check_http_tcp with
         http_stage 1/2, where retained packet->http_method.ptr from the
         freed packet 1 may be consulted. */
      ndpi_detection_process_packet(module, flow,
                                    pkt2, (unsigned short)p2_len,
                                    (u_int64_t)2,
                                    src, dst);
    }

    /* --- Packet 3: another fuzzed segment in the same flow, to push the
       extra-packet re-entry machine (max_extra_packets_to_check) further,
       keeping persistent line/method state live across more iterations. */
    if (fuzz_payload_len > 0) {
      ndpi_detection_process_packet(module, flow,
                                    pkt2, (unsigned short)p2_len,
                                    (u_int64_t)3,
                                    src, dst);
    }

    free(pkt2);
  }

  /* Clean up per-input allocations we own. The module is persistent. */
  ndpi_free(src);
  ndpi_free(dst);
  ndpi_free(flow);

  return 0;
}
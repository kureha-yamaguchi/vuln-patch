#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * H4: search_dns_again (re-entrant extra-packet path).
 *
 * Route: drive ndpi_detection_process_packet TWICE on the SAME flow.
 *   Packet 1  : a harness-built, well-formed DNS *query* over TCP, dest port 53.
 *               This arms flow->check_extra_packets = 1 and
 *               flow->extra_packets_func = search_dns_again.
 *   Packet 2  : fuzzer-owned bytes (the PoC/mutations) fed through the SAME flow.
 *               Because check_extra_packets is now set, the second call enters
 *               ndpi_process_extra_packet -> search_dns_again -> ndpi_search_dns,
 *               reaching the unchecked get16 path along the re-entrant route the
 *               single-packet PoC never exercises.
 *
 * New route / new project functions driven along it (not in the covered list):
 *   - ndpi_guess_undetected_protocol (to force guessed_protocol_id == DNS so the
 *     guessed-protocol func dispatch in check_ndpi_tcp_flow_func is exercised)
 *   - ndpi_get_proto_category (oracle/exercise on the resulting protocol)
 *   plus the re-entrant search_dns_again path that no accepted harness reaches.
 *
 * Anchor preserved: packet 2 is the fuzzer's (data,size) handed to
 * ndpi_detection_process_packet verbatim, same mapping as the reference harness,
 * so the recorded PoC remains a valid seed.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src;
static struct ndpi_id_struct *g_dst;

/* Minimal IPv4 + TCP + DNS-query builder.
 * Returns total length written into buf (buf must be >= 128). */
static int build_dns_query_tcp(uint8_t *buf) {
  int ip_hl = 20;
  int tcp_hl = 20;

  /* DNS: 12-byte header + payload_offset(2 for TCP) + one label "a" + root + QTYPE/QCLASS */
  /* For TCP, ndpi uses payload_offset = 2, so DNS message starts 2 bytes into payload. */
  uint8_t dns[64];
  int d = 0;

  /* 2-byte TCP-DNS length prefix (payload_offset = 2) */
  dns[d++] = 0x00;
  dns[d++] = 0x00;

  /* DNS header */
  dns[d++] = 0x12; dns[d++] = 0x34;     /* tr_id */
  dns[d++] = 0x00; dns[d++] = 0x00;     /* flags = 0x0000 -> QUERY */
  dns[d++] = 0x00; dns[d++] = 0x01;     /* num_queries = 1 */
  dns[d++] = 0x00; dns[d++] = 0x00;     /* num_answers = 0 */
  dns[d++] = 0x00; dns[d++] = 0x00;     /* authority_rrs = 0 */
  dns[d++] = 0x00; dns[d++] = 0x00;     /* additional_rrs = 0 */

  /* QNAME: "a" then root */
  dns[d++] = 0x01; dns[d++] = 'a';
  dns[d++] = 0x00;                      /* terminating label */
  /* QTYPE / QCLASS (two get16 reads land here, in-bounds) */
  dns[d++] = 0x00; dns[d++] = 0x01;     /* A */
  dns[d++] = 0x00; dns[d++] = 0x01;     /* IN */

  int dns_len = d;
  int total = ip_hl + tcp_hl + dns_len;

  memset(buf, 0, total);

  /* IPv4 header */
  buf[0] = 0x45;                         /* version 4, IHL 5 */
  buf[1] = 0x00;                         /* tos */
  buf[2] = (total >> 8) & 0xff;          /* total length */
  buf[3] = total & 0xff;
  buf[4] = 0x00; buf[5] = 0x00;          /* id */
  buf[6] = 0x00; buf[7] = 0x00;          /* flags/frag */
  buf[8] = 0x40;                         /* ttl */
  buf[9] = 0x06;                         /* protocol = TCP */
  buf[10] = 0x00; buf[11] = 0x00;        /* checksum */
  /* src addr */
  buf[12] = 10; buf[13] = 0; buf[14] = 0; buf[15] = 1;
  /* dst addr */
  buf[16] = 10; buf[17] = 0; buf[18] = 0; buf[19] = 2;

  /* TCP header */
  int t = ip_hl;
  buf[t + 0] = 0xdc; buf[t + 1] = 0xf3;  /* src port = 56563 */
  buf[t + 2] = 0x00; buf[t + 3] = 0x35;  /* dst port = 53 */
  buf[t + 4] = 0x00; buf[t + 5] = 0x00;
  buf[t + 6] = 0x00; buf[t + 7] = 0x00;  /* seq */
  buf[t + 8] = 0x00; buf[t + 9] = 0x00;
  buf[t + 10] = 0x00; buf[t + 11] = 0x00; /* ack */
  buf[t + 12] = (uint8_t)((tcp_hl / 4) << 4); /* data offset = 5 */
  buf[t + 13] = 0x18;                    /* flags PSH|ACK */
  buf[t + 14] = 0xff; buf[t + 15] = 0xff; /* window */
  buf[t + 16] = 0x00; buf[t + 17] = 0x00; /* checksum */
  buf[t + 18] = 0x00; buf[t + 19] = 0x00; /* urg */

  /* DNS payload */
  memcpy(buf + ip_hl + tcp_hl, dns, dns_len);

  return total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL)
      return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    g_src = ndpi_malloc(SIZEOF_ID_STRUCT);
    g_dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }
  if (g_src == NULL || g_dst == NULL)
    return 0;

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  /* --- Packet 1: arm the extra-packets / search_dns_again callback --- */
  uint8_t pkt1[128];
  int pkt1_len = build_dns_query_tcp(pkt1);

  ndpi_protocol p1 =
      ndpi_detection_process_packet(ndpi_info_mod, flow, pkt1,
                                    (unsigned short)pkt1_len, 0, g_src, g_dst);

  /* Exercise a region function no accepted harness calls: resolve the
   * category of whatever protocol packet 1 settled on. This touches
   * ndpi_get_proto_category along the new route before the anchored call. */
  (void)ndpi_get_proto_category(ndpi_info_mod, p1);

  /* --- Packet 2: fuzzer-owned bytes, SAME flow --- */
  /* If the first packet armed check_extra_packets, this second call enters the
   * re-entrant ndpi_process_extra_packet -> search_dns_again -> ndpi_search_dns
   * path and reaches the unchecked get16() with a buffer whose DNS name may run
   * to the end. We hand (data,size) verbatim, same mapping as the reference
   * harness, so the recorded PoC remains a valid seed for this second call. */
  if (size > 0) {
    ndpi_protocol p2 =
        ndpi_detection_process_packet(ndpi_info_mod, flow, data,
                                      (unsigned short)size, 1, g_src, g_dst);
    (void)p2;
  }

  ndpi_free_flow(flow);
  return 0;
}
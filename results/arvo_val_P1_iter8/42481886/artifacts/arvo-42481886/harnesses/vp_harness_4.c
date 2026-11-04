#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * H4: search_dns_again (re-entrant extra-packet path).
 *
 * Route: arm the DNS extra-packet machinery with a clean DNS *query*
 * (search_valid_dns in the query branch sets flow->check_extra_packets = 1
 * and flow->extra_packets_func = search_dns_again). Then feed a second packet
 * on the SAME flow struct. ndpi_detection_process_packet now takes the
 * check_extra_packets path -> ndpi_process_extra_packet -> search_dns_again
 * -> ndpi_search_dns, re-entering the same unchecked get16 code the PoC hit,
 * but via a call path the single-packet PoC never exercises.
 *
 * Packet 1 is synthesised by the harness (fixed IPv4+TCP+DNS-query header,
 * so it reliably passes the validity gate and arms the callback). Packet 2 is
 * driven directly from the fuzzer bytes the same way the reference harness
 * maps (data,size) -> ndpi_detection_process_packet, so the recorded PoC is a
 * valid seed and the fuzzer owns the overread-triggering fields.
 *
 * A NEW project function is exercised vs. the accepted set:
 * ndpi_process_extra_packet (reached via the check_extra_packets path) and
 * search_dns_again. No accepted harness drives the re-entrant path.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src;
static struct ndpi_id_struct *g_dst;

/*
 * Build a minimal valid IPv4 + TCP + DNS-query packet that arms
 * flow->extra_packets_func = search_dns_again.
 *
 * Layout:
 *   [0..19]   IPv4 header (IHL=5, total_len filled below, proto=6 TCP)
 *   [20..39]  TCP header (data offset = 5 -> 20 bytes), dest port = 53
 *   [40..]    2 bytes payload_offset (TCP gives payload_offset=2 inside dns.c)
 *             then 12-byte DNS header + a short query name + query type.
 *
 * DNS header must be a QUERY (flags & 0xF870 == 0), num_queries=1,
 * num_answers=0, authority_rrs=0.
 */
static size_t build_dns_query_packet(uint8_t *buf, size_t cap) {
  /* DNS: 12-byte header + name "a\0" + qtype(2) + qclass(2) */
  const uint8_t dns[] = {
    0x12, 0x34,             /* tr_id */
    0x00, 0x00,             /* flags: QUERY, opcode 0, rd 0 */
    0x00, 0x01,             /* num_queries = 1 */
    0x00, 0x00,             /* num_answers = 0 */
    0x00, 0x00,             /* authority_rrs = 0 */
    0x00, 0x00,             /* additional_rrs = 0 */
    0x01, 'a', 0x00,        /* label "a" then terminating 0 */
    0x00, 0x01,             /* qtype = A */
    0x00, 0x01              /* qclass = IN */
  };

  size_t ip_hdr = 20, tcp_hdr = 20;
  size_t total = ip_hdr + tcp_hdr + sizeof(dns);
  if (total > cap) return 0;

  memset(buf, 0, total);

  /* IPv4 header */
  buf[0] = 0x45;                      /* version 4, IHL 5 */
  buf[1] = 0x00;                      /* tos */
  buf[2] = (uint8_t)(total >> 8);     /* total length */
  buf[3] = (uint8_t)(total & 0xff);
  buf[8] = 0x40;                      /* ttl */
  buf[9] = 0x06;                      /* protocol = TCP */
  /* src/dst addr zero is fine */

  /* TCP header at offset 20 */
  uint8_t *tcp = buf + ip_hdr;
  tcp[0] = 0x30; tcp[1] = 0x39;       /* src port 12345 */
  tcp[2] = 0x00; tcp[3] = 0x35;       /* dst port 53 */
  /* seq / ack zero */
  tcp[12] = 0x50;                     /* data offset = 5 (20 bytes), no flags */
  tcp[13] = 0x18;                     /* PSH+ACK */

  /* DNS payload */
  memcpy(buf + ip_hdr + tcp_hdr, dns, sizeof(dns));

  return total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL) return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    g_src = ndpi_malloc(SIZEOF_ID_STRUCT);
    g_dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }
  if (g_src == NULL || g_dst == NULL) return 0;

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  /* ---- Packet 1: arm search_dns_again via a clean DNS query ---- */
  uint8_t p1[128];
  size_t p1len = build_dns_query_packet(p1, sizeof(p1));
  if (p1len > 0) {
    ndpi_detection_process_packet(ndpi_info_mod, flow, p1, (unsigned short)p1len,
                                  0, g_src, g_dst);
  }

  /*
   * ---- Packet 2: fuzzer-controlled, same flow ----
   * If packet 1 set flow->check_extra_packets, this second call enters
   * ndpi_process_extra_packet -> search_dns_again -> ndpi_search_dns,
   * re-driving the unchecked get16 path. The bytes are passed through exactly
   * as the reference harness does (no length prefix, no re-encoding), so the
   * recorded PoC remains a valid trigger and the fuzzer owns the fields that
   * place the DNS name at the buffer edge.
   */
  if (size > 0) {
    ndpi_detection_process_packet(ndpi_info_mod, flow, data, (unsigned short)size,
                                  1, g_src, g_dst);
  }

  ndpi_free_flow(flow);
  return 0;
}
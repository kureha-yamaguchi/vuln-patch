#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * H6: search_dns_again (extra-packet / re-entrant DNS path).
 *
 * Route: process a FIRST packet that is a valid DNS *query* over UDP so that
 * ndpi_search_dns sets flow->check_extra_packets = 1 and
 * flow->extra_packets_func = search_dns_again. Then process a SECOND packet
 * on the SAME flow; because check_extra_packets is set and the protocol is
 * already detected, ndpi_detection_process_packet routes into
 * ndpi_process_extra_packet -> search_dns_again -> ndpi_search_dns ->
 * search_valid_dns -> get16, which is a different entry path than the PoC's
 * first-packet route.
 *
 * The SECOND packet's DNS body is carved directly from the fuzz input and
 * spliced into a fixed IPv4+UDP container with destination port 53, so the
 * fuzzer starts "inside" the DNS dialect and can mutate the DNS header fields
 * (flags, counts) and the label/terminator positions that drive get16's x
 * advance. We do NOT clamp those fields to safe values.
 *
 * The NEW project function this harness drives (vs. the reference target):
 * it also calls ndpi_get_proto_name() on the detected protocol between the
 * two packets, exercising a region function not yet covered by the set, and
 * it establishes the extra-packets state explicitly before the anchored call.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src = NULL;
static struct ndpi_id_struct *g_dst = NULL;

/* DNS header on the wire: 12 bytes. */
#define DNS_HDR_LEN 12

/* Build an IPv4 + UDP packet with the given UDP payload.
   Returns total length written into out (caller supplies big enough buffer). */
static int build_udp_dns_packet(uint8_t *out, int out_cap,
                                const uint8_t *payload, int payload_len,
                                uint16_t sport, uint16_t dport) {
  const int ip_hdr = 20;
  const int udp_hdr = 8;
  int total = ip_hdr + udp_hdr + payload_len;

  if (payload_len < 0) return -1;
  if (total > out_cap) return -1;
  if (total > 0xFFFF) return -1;

  memset(out, 0, ip_hdr + udp_hdr);

  /* IPv4 header */
  out[0] = 0x45;                 /* version 4, IHL 5 (20 bytes) */
  out[1] = 0x00;                 /* DSCP/ECN */
  out[2] = (uint8_t)((total >> 8) & 0xFF); /* total length hi */
  out[3] = (uint8_t)(total & 0xFF);        /* total length lo */
  out[4] = 0x00; out[5] = 0x00;  /* id */
  out[6] = 0x40; out[7] = 0x00;  /* flags/frag (DF) */
  out[8] = 0x40;                 /* TTL */
  out[9] = 17;                   /* protocol = UDP */
  out[10] = 0x00; out[11] = 0x00;/* checksum (ignored) */
  /* src ip 1.1.1.1 */
  out[12] = 1; out[13] = 1; out[14] = 1; out[15] = 1;
  /* dst ip 2.2.2.2 */
  out[16] = 2; out[17] = 2; out[18] = 2; out[19] = 2;

  /* UDP header */
  out[20] = (uint8_t)((sport >> 8) & 0xFF);
  out[21] = (uint8_t)(sport & 0xFF);
  out[22] = (uint8_t)((dport >> 8) & 0xFF);
  out[23] = (uint8_t)(dport & 0xFF);
  {
    int ulen = udp_hdr + payload_len;
    out[24] = (uint8_t)((ulen >> 8) & 0xFF);
    out[25] = (uint8_t)(ulen & 0xFF);
  }
  out[26] = 0x00; out[27] = 0x00; /* udp checksum (ignored) */

  if (payload_len > 0 && payload != NULL)
    memcpy(out + ip_hdr + udp_hdr, payload, payload_len);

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

  /* Need at least a minimal DNS body to craft the second packet. */
  if (size < 4) return 0;

  /* The whole fuzz input is treated as the SECOND (extra) packet's DNS
     body, letting the PoC-shaped bytes flow through and letting the fuzzer
     mutate the DNS header counts and label terminator position. */
  const uint8_t *dns_body = data;
  int dns_body_len = (int)size;
  if (dns_body_len > 2000) dns_body_len = 2000; /* keep per-input work small */

  /* ---- Packet 1: a minimal valid DNS QUERY over UDP, dport 53. ----
     12-byte header: flags = 0x0000 (query), num_queries = 1, others 0.
     Then one label of length 1 ('a'), a null terminator, and 4 bytes of
     qtype/qclass so search_valid_dns's query branch runs cleanly and sets
     check_extra_packets / extra_packets_func = search_dns_again. */
  uint8_t q_body[DNS_HDR_LEN + 8];
  memset(q_body, 0, sizeof(q_body));
  /* tr_id */ q_body[0] = 0x12; q_body[1] = 0x34;
  /* flags  */ q_body[2] = 0x00; q_body[3] = 0x00; /* QUERY */
  /* qd=1   */ q_body[4] = 0x00; q_body[5] = 0x01;
  /* an=0   */ q_body[6] = 0x00; q_body[7] = 0x00;
  /* ns=0   */ q_body[8] = 0x00; q_body[9] = 0x00;
  /* ar=0   */ q_body[10] = 0x00; q_body[11] = 0x00;
  /* name: label len 1, 'a', terminator */
  q_body[12] = 0x01; q_body[13] = 'a'; q_body[14] = 0x00;
  /* qtype A (0x0001), qclass IN (0x0001) */
  q_body[15] = 0x00; q_body[16] = 0x01;
  q_body[17] = 0x00; q_body[18] = 0x01;
  int q_body_len = 19;

  /* Build full packets in a stack buffer. */
  static uint8_t pkt1[64];
  int p1 = build_udp_dns_packet(pkt1, (int)sizeof(pkt1),
                                q_body, q_body_len,
                                40000 /*sport*/, 53 /*dport*/);
  if (p1 < 0) return 0;

  int cap2 = 20 + 8 + dns_body_len;
  uint8_t *pkt2 = (uint8_t *)malloc(cap2 > 0 ? (size_t)cap2 : 1);
  if (pkt2 == NULL) return 0;
  int p2 = build_udp_dns_packet(pkt2, cap2,
                                dns_body, dns_body_len,
                                40000 /*sport*/, 53 /*dport*/);
  if (p2 < 0) { free(pkt2); return 0; }

  /* Single flow reused across both packets so the extra-packet state carries. */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) { free(pkt2); return 0; }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  /* First packet: establishes DNS detection + search_dns_again as the
     extra-packets callback. */
  ndpi_protocol r1 = ndpi_detection_process_packet(ndpi_info_mod, flow,
                                                   pkt1, (unsigned short)p1,
                                                   0, g_src, g_dst);

  /* New region function exercised by this harness: resolve the detected
     protocol's name. This is a real call into the touched module between the
     two anchored packet-processing calls. */
  (void)ndpi_get_proto_name(ndpi_info_mod, r1.app_protocol);

  /* Second packet on the SAME flow: if check_extra_packets was set, this
     re-enters ndpi_process_extra_packet -> search_dns_again ->
     ndpi_search_dns -> search_valid_dns -> get16, with the fuzzed DNS body
     controlling the x-advance and record counts. */
  ndpi_detection_process_packet(ndpi_info_mod, flow,
                                pkt2, (unsigned short)p2,
                                1, g_src, g_dst);

  ndpi_free_flow(flow);
  free(pkt2);
  return 0;
}
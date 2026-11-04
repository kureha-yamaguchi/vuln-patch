#include "ndpi_api.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/* Build an IPv4 + UDP DNS packet with port 53, a valid DNS query header,
   and attacker-controlled DNS body (label bytes). Returns total length. */
static int build_dns_udp_packet(uint8_t *out, size_t out_cap,
                                const uint8_t *body, size_t body_len) {
  size_t ip_hdr = 20, udp_hdr = 8;
  size_t total = ip_hdr + udp_hdr + body_len;
  if (total > out_cap || total > 0xFFFF) return -1;
  memset(out, 0, total);

  /* IPv4 header */
  out[0] = 0x45;                 /* version 4, IHL 5 */
  out[1] = 0x00;                 /* tos */
  out[2] = (uint8_t)(total >> 8);/* total length hi */
  out[3] = (uint8_t)(total);     /* total length lo */
  out[4] = 0x00; out[5] = 0x00;  /* id */
  out[6] = 0x40; out[7] = 0x00;  /* flags/frag (DF) */
  out[8] = 0x40;                 /* ttl */
  out[9] = 17;                   /* protocol = UDP */
  out[10] = 0x00; out[11] = 0x00;/* checksum (ignored) */
  /* src ip 1.2.3.4 */
  out[12] = 1; out[13] = 2; out[14] = 3; out[15] = 4;
  /* dst ip 5.6.7.8 */
  out[16] = 5; out[17] = 6; out[18] = 7; out[19] = 8;

  /* UDP header */
  size_t u = ip_hdr;
  size_t udp_len = udp_hdr + body_len;
  out[u+0] = 0x00; out[u+1] = 53;        /* src port 53 */
  out[u+2] = 0x00; out[u+3] = 53;        /* dst port 53 */
  out[u+4] = (uint8_t)(udp_len >> 8);    /* length hi */
  out[u+5] = (uint8_t)(udp_len);         /* length lo */
  out[u+6] = 0x00; out[u+7] = 0x00;      /* checksum (ignored) */

  /* DNS body */
  memcpy(out + ip_hdr + udp_hdr, body, body_len);
  return (int)total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL) return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }
  if (src == NULL || dst == NULL) return 0;

  /* We need some bytes to craft the DNS body (the label-length region). */
  if (size < 1) return 0;

  /*
   * ANCHOR: still pass (data, size) as a raw packet to the real API so the
   * recorded PoC remains a valid seed and the fuzzer can reach the original
   * get16 site directly.  This is done LAST so that on a fixed build the new
   * route below is fully exercised first.
   *
   * EXPLORE (H4): construct a well-formed IPv4+UDP DNS *query* whose header
   * passes search_valid_dns (flags=0x0000, num_queries=1, answers=0), then
   * splice fuzz bytes into the DNS body so the host_server_name extraction
   * loop in ndpi_search_dns walks attacker-controlled label lengths.  The
   * query path sets flow->check_extra_packets=1, so a SECOND packet drives
   * ndpi_process_extra_packet -> search_dns_again -> ndpi_search_dns, a route
   * no accepted harness exercises.
   */

  /* --- Build the DNS body: 12-byte header + fuzz-controlled label area --- */
  uint8_t body[1500];
  size_t body_len = 0;

  /* ndpi_dns_packet_header is 12 bytes: tr_id, flags, num_queries,
     num_answers, authority_rrs, additional_rrs (all 16-bit, big-endian). */
  uint8_t hdr[12];
  memset(hdr, 0, sizeof(hdr));
  hdr[0] = 0x12; hdr[1] = 0x34;   /* tr_id */
  hdr[2] = 0x00; hdr[3] = 0x00;   /* flags = 0x0000 -> QUERY */
  hdr[4] = 0x00; hdr[5] = 0x01;   /* num_queries = 1 */
  hdr[6] = 0x00; hdr[7] = 0x00;   /* num_answers = 0 */
  hdr[8] = 0x00; hdr[9] = 0x00;   /* authority_rrs = 0 */
  hdr[10] = 0x00; hdr[11] = 0x00; /* additional_rrs = 0 */

  if (body_len + sizeof(hdr) <= sizeof(body)) {
    memcpy(body + body_len, hdr, sizeof(hdr));
    body_len += sizeof(hdr);
  }

  /* Append fuzz bytes verbatim as the question section (label-length prefixed
     names).  These bytes are fully attacker-controlled: label lengths (cl),
     label contents, and the '\0' terminator position all come from the fuzzer
     so the extraction loop (and get16 for query_type) sees hostile values. */
  size_t avail = sizeof(body) - body_len;
  size_t copy = size < avail ? size : avail;
  memcpy(body + body_len, data, copy);
  body_len += copy;

  uint8_t pkt[1600];
  int pkt_len = build_dns_udp_packet(pkt, sizeof(pkt), body, body_len);

  if (pkt_len > 0) {
    struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (flow != NULL) {
      memset(flow, 0, SIZEOF_FLOW_STRUCT);
      memset(src, 0, SIZEOF_ID_STRUCT);
      memset(dst, 0, SIZEOF_ID_STRUCT);

      /* First packet: valid DNS query -> search_valid_dns passes ->
         host_server_name extraction loop runs on fuzzed label bytes ->
         query path sets flow->check_extra_packets = 1. */
      ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                    (unsigned short)pkt_len, 0, src, dst);

      /* Second packet on the same flow: because the detected protocol stack
         is now set and check_extra_packets is armed, this re-enters the DNS
         dissector via ndpi_process_extra_packet -> search_dns_again ->
         ndpi_search_dns, re-running the extraction loop + get16 on a new
         fuzzed body through a DIFFERENT entry route. */
      ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                    (unsigned short)pkt_len, 1, src, dst);

      ndpi_free_flow(flow);
    }
  }

  /* --- ANCHOR: raw PoC path (keeps the recorded seed meaningful) --- */
  {
    struct ndpi_flow_struct *flow2 = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (flow2 != NULL) {
      memset(flow2, 0, SIZEOF_FLOW_STRUCT);
      memset(src, 0, SIZEOF_ID_STRUCT);
      memset(dst, 0, SIZEOF_ID_STRUCT);
      ndpi_detection_process_packet(ndpi_info_mod, flow2, data,
                                    (unsigned short)size, 0, src, dst);
      ndpi_free_flow(flow2);
    }
  }

  return 0;
}
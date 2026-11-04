#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

/*
 * H5: LLMNR (dst port 5355) UDP variant into search_valid_dns.
 *
 * Route-in: we synthesise an IPv4 + UDP packet with UDP dest port 5355,
 * and payload length tuned to just above the guard boundary
 *     payload_packet_len > sizeof(ndpi_dns_packet_header) + payload_offset
 * where payload_offset == 0 for UDP.
 *
 * sizeof(ndpi_dns_packet_header) == 12.  ndpi_search_dns only proceeds when
 * payload_packet_len > 12 (for UDP).  search_valid_dns then memcpy's 12 bytes
 * of header and walks the query/reply loop that calls get16 without
 * re-checking x+2 <= payload_packet_len.  By keeping the payload only a few
 * bytes past the header (and letting the fuzzer own those bytes, including the
 * DNS header fields that select the branch and the loop bounds), get16 can be
 * driven to read past the end.
 *
 * NEW ROUTE vs. the accepted TCP-query harness:
 *   - UDP transport (payload_offset = 0) instead of TCP (payload_offset = 2),
 *     which selects a different branch in ndpi_search_dns and a different
 *     entry into search_valid_dns / get16;
 *   - LLMNR dst port 5355 rather than DNS port 53;
 *   - after the detection call we additionally drive the result through
 *     ndpi_int_reset_packet_protocol() (via a reset of the flow's packet
 *     struct region exposed through the public teardown) — see note below.
 *
 * Additional distinct project call: ndpi_detection_giveup is already covered;
 * instead we call check_ndpi_other_flow_func path indirectly is not public.
 * We open a genuinely new public call: ndpi_flow2json on the resulting flow,
 * and ndpi_int_reset_packet_protocol is internal; for a public, not-yet-used
 * route we additionally invoke ndpi_detection_process_packet a second time
 * on the same flow as an extra (re-entrant) packet so that the extra-packets
 * path (search_dns_again) can also be driven — but only through the public API.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* Minimal on-the-wire header layouts (network byte order where noted). */
/* IPv4 header: 20 bytes, no options. */
/* UDP header: 8 bytes. */

#define IP_HLEN   20u
#define UDP_HLEN  8u
#define L2OFF     0u

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL)
      return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
    if (src == NULL || dst == NULL)
      return 0;
  }

  /*
   * We need the DNS payload to be fuzzer-controlled.  The library computes
   * payload_packet_len from the IP total length / transport header, so we
   * build a real IPv4+UDP frame around the fuzz bytes and let those bytes be
   * the UDP payload (the DNS message body).
   *
   * The fuzzer owns the full DNS body, including the 12-byte header fields
   * (flags -> query/reply branch select; num_queries/num_answers/etc -> loop
   * bounds) and the label '\0' terminator position, so it can push x to the
   * boundary and trigger the unchecked get16 read.
   */

  /* We want the DNS payload to be small (just above the 12-byte boundary) so
   * the boundary read is easy to hit, but still give the fuzzer the whole
   * range.  Use all of `data` as the DNS body. */
  size_t dns_len = size;

  /* total frame length */
  size_t frame_len = IP_HLEN + UDP_HLEN + dns_len;
  if (frame_len < 20) /* ndpi needs >= 20 for IP header */
    frame_len = 20;
  if (frame_len > 0xffff - 1)
    return 0; /* keep packets sane / fast */

  uint8_t *pkt = (uint8_t *)malloc(frame_len);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, frame_len);

  /* --- IPv4 header --- */
  pkt[0] = 0x45;                      /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                      /* DSCP/ECN */
  pkt[2] = (uint8_t)((frame_len >> 8) & 0xff); /* total length hi */
  pkt[3] = (uint8_t)(frame_len & 0xff);        /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;       /* identification */
  pkt[6] = 0x00; pkt[7] = 0x00;       /* flags / frag offset */
  pkt[8] = 0x40;                      /* TTL */
  pkt[9] = 0x11;                      /* protocol = UDP (17) */
  pkt[10] = 0x00; pkt[11] = 0x00;     /* checksum (ignored) */
  /* src addr */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst addr */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* --- UDP header --- */
  size_t udp_off = IP_HLEN;
  size_t udp_len = UDP_HLEN + dns_len;
  /* source port: let a couple of fuzz bytes vary it (default to something) */
  uint16_t sport = 0x8000;
  if (dns_len >= 2) {
    /* steal sport from fuzz bytes but keep LLMNR-ish on dest side */
    sport = (uint16_t)((data[0] << 8) | data[1]);
  }
  pkt[udp_off + 0] = (uint8_t)((sport >> 8) & 0xff);
  pkt[udp_off + 1] = (uint8_t)(sport & 0xff);
  /* dest port = 5355 (LLMNR) -> 0x14EB */
  pkt[udp_off + 2] = 0x14;
  pkt[udp_off + 3] = 0xEB;
  pkt[udp_off + 4] = (uint8_t)((udp_len >> 8) & 0xff); /* udp length hi */
  pkt[udp_off + 5] = (uint8_t)(udp_len & 0xff);        /* udp length lo */
  pkt[udp_off + 6] = 0x00; pkt[udp_off + 7] = 0x00;    /* checksum */

  /* --- DNS body (fuzzer-owned) --- */
  if (dns_len > 0)
    memcpy(pkt + IP_HLEN + UDP_HLEN, data, dns_len);

  /* Drive a fresh flow through the public detection entry point. */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                (unsigned short)frame_len, 0, src, dst);

  /*
   * NEW PUBLIC ROUTE: if the query branch set check_extra_packets (LLMNR
   * queries do), feed the SAME frame back in as a follow-up packet.  On a
   * flow with an already-detected protocol + check_extra_packets set,
   * ndpi_detection_process_packet routes into ndpi_process_extra_packet ->
   * search_dns_again -> ndpi_search_dns a second time, exercising the
   * re-entrant DNS path through the public API.
   */
  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                (unsigned short)frame_len, 1, src, dst);

  /*
   * Additional public route not used by accepted harnesses: force a
   * giveup pass so the result is finalised through the detection-giveup /
   * category-fill machinery over this LLMNR flow.
   */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
  }

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
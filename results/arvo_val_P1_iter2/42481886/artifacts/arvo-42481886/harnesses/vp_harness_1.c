#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Sibling-bug harness for the DNS get16() heap-buffer-overflow
 * (src/lib/protocols/dns.c:40).
 *
 * ROOT CAUSE: search_valid_dns() and the DNS reply dissector walk an index
 * `x` through flow->packet.payload and hand it to get16(), which does an
 * unchecked 2-byte read *(u_int16_t*)&payload[*i]. The bounds tests guard
 * x against payload_packet_len but get16() reads TWO bytes, so an x that is
 * payload_packet_len-1 (or any index advanced past the end by the earlier
 * name-walking / x+=4 / data_len arithmetic) reads off the end.
 *
 * The only public route into ndpi_search_dns -> search_valid_dns -> get16
 * is ndpi_detection_process_packet(), which is exactly what the reference
 * harness drives. We keep the reference bytes-to-API mapping (pass the raw
 * fuzz buffer as the packet) so the recorded PoC remains a valid seed.
 *
 * DIVERGENCE from the reference harness: the DNS dissector sets
 * flow->check_extra_packets / extra_packets_func (search_dns_again ->
 * ndpi_search_dns again) on a query, and the reply path is only exercised
 * on a follow-up packet. The reference harness processes exactly one packet
 * per flow and throws it away. Here we REPLAY the same packet several times
 * through the SAME flow, so the extra-packet / search_dns_again re-entrant
 * path is driven and the reply-dissection branch of search_valid_dns (the
 * one with the get16() calls after the x+=4 / data_len arithmetic) gets a
 * chance to run with carried-over flow state. This opens the re-entrant
 * route into get16() that a single-shot harness never reaches.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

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
  }

  if (src == NULL || dst == NULL)
    return 0;

  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow == NULL)
    return 0;
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /*
   * Drive the SAME packet through the SAME flow several times.
   *
   * First call: anchors on the original mapping (same as the reference
   * harness) and runs the query/reply dissection in search_valid_dns.
   * If it is detected as a DNS query, the dissector arms
   * check_extra_packets + extra_packets_func = search_dns_again and
   * expects follow-up packets.
   *
   * Subsequent calls with the same buffer re-enter
   * ndpi_process_extra_packet -> search_dns_again -> ndpi_search_dns ->
   * search_valid_dns -> get16() with carried-over flow state, exercising
   * the re-entrant route into the vulnerable 2-byte read along a path the
   * single-shot reference harness does not take.
   */
  const unsigned int rounds = 4;
  for (unsigned int r = 0; r < rounds; r++) {
    ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow,
                                  data, (unsigned short)size,
                                  (u_int64_t)r, src, dst);
  }

  ndpi_free_flow(ndpi_flow);
  return 0;
}
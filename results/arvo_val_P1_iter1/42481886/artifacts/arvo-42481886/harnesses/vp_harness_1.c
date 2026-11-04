#include "ndpi_api.h"
#include <stdint.h>
#include <stdio.h>

#include <stdlib.h>
#include <string.h>

/*
 * Root-cause probe for the DNS get16() heap over-read.
 *
 * get16() reads two bytes at payload[*i] with no check against
 * payload_packet_len. The DNS dissector (search_valid_dns) reaches it from
 * several places: the query-type read after the name terminator, and the
 * rsp_type / data_len reads in the reply path. It is reached via
 * ndpi_detection_process_packet for TCP and UDP, and again via
 * search_dns_again for extra packets.
 *
 * The main input is passed exactly like the reference harness:
 * (Data, Size) -> ndpi_detection_process_packet.
 *
 * The harness then explores further:
 *  - It replays the packet on the same flow, so the extra-packet path
 *    (ndpi_process_extra_packet -> search_dns_again -> ndpi_search_dns)
 *    runs over the same bytes.
 *  - It replays shortened, exactly-sized heap copies on fresh flows. Each
 *    truncation moves the payload end relative to the name terminator and
 *    the rr fields, so any unchecked 2-byte read past the end hits a
 *    redzone.
 */

struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
struct ndpi_id_struct *src;
struct ndpi_id_struct *dst;

static void run_fresh(const uint8_t *buf, size_t len, int repeats) {
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL)
    return;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  for (int r = 0; r < repeats; r++) {
    ndpi_detection_process_packet(ndpi_info_mod, flow, buf,
                                  (unsigned short)len, (u_int64_t)r * 1000,
                                  src, dst);
  }

  ndpi_free_flow(flow);
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /*
   * 1) Anchor: identical mapping to the reference harness, with a single
   *    packet on a fresh flow.
   */
  {
    struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
    memset(src, 0, SIZEOF_ID_STRUCT);
    memset(dst, 0, SIZEOF_ID_STRUCT);
    ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, Data, Size, 0,
                                  src, dst);

    /*
     * 2) Re-entrant use: feed the same bytes again on the same flow. If the
     *    first pass marked the flow as a DNS query (check_extra_packets = 1,
     *    extra_packets_func = search_dns_again), this re-enters
     *    ndpi_search_dns via the extra-packet path.
     */
    ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, Data, Size, 1000,
                                  src, dst);
    ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, Data, Size, 2000,
                                  src, dst);
    ndpi_free_flow(ndpi_flow);
  }

  if (Size < 20 || Size > 65535)
    return 0;

  /*
   * 3) Sibling exploration: exactly-sized heap copies of shorter prefixes.
   *    Each copy shifts where the payload ends relative to the DNS name
   *    terminator and the answer rr fields read by get16().
   */
  size_t max_cuts = Size - 20;
  if (max_cuts > 6)
    max_cuts = 6;

  for (size_t cut = 1; cut <= max_cuts; cut++) {
    size_t len = Size - cut;
    uint8_t *copy = (uint8_t *)malloc(len);
    if (copy == NULL)
      break;
    memcpy(copy, Data, len);
    run_fresh(copy, len, 2);
    free(copy);
  }

  return 0;
}
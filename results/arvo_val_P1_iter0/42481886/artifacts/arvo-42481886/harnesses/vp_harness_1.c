#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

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

  /*
   * ANCHOR: keep the reference harness's exact bytes-to-API mapping.
   * The recorded PoC was a raw IP/TCP/UDP packet buffer fed directly as
   * (data, size) to ndpi_detection_process_packet.  The crash is a
   * heap-buffer-overflow READ in get16() reached via the DNS dissector:
   * search_valid_dns() / ndpi_search_dns() call get16() with an index
   * derived from the DNS header counts without verifying that *i+2 stays
   * within payload_packet_len.  Any packet that lands in the DNS dissector
   * with payload too short for the offsets get16() reads is a sibling.
   */

  /* First pass: drive the parsed packet straight into the DNS dissector. */
  {
    struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (ndpi_flow == NULL)
      return 0;
    memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
    memset(src, 0, SIZEOF_ID_STRUCT);
    memset(dst, 0, SIZEOF_ID_STRUCT);

    ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, data,
                                  (unsigned short)size, 0, src, dst);

    /*
     * EXPLORE: the DNS dissector for a *query* sets check_extra_packets=1
     * and extra_packets_func = search_dns_again, so feeding the SAME packet
     * again to the same flow re-enters the dissector through the extra-packet
     * path (ndpi_process_extra_packet -> search_dns_again -> ndpi_search_dns
     * -> search_valid_dns -> get16), a call path the reference harness never
     * exercises because it allocates a fresh flow every time.
     */
    unsigned i;
    for (i = 0; i < 4; i++) {
      ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, data,
                                    (unsigned short)size, 0, src, dst);
    }

    ndpi_free_flow(ndpi_flow);
  }

  /*
   * EXPLORE further: re-run on a fresh flow but with a truncated view of the
   * same bytes.  Mutations of the PoC that shrink the payload while keeping
   * the DNS header counts large are exactly the sibling condition the faulty
   * get16() bounds assumption misses, so try a couple of truncations that
   * still carry enough header to reach the dissector.
   */
  if (size > 24) {
    unsigned short cut;
    unsigned short cuts[2];
    cuts[0] = (unsigned short)(size - 1);
    cuts[1] = (unsigned short)(20 + ((data[0] * 7u + data[1]) % (size - 20 + 1)));

    unsigned k;
    for (k = 0; k < 2; k++) {
      cut = cuts[k];
      if (cut < 20 || cut > size)
        continue;

      struct ndpi_flow_struct *flow2 = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
      if (flow2 == NULL)
        break;
      memset(flow2, 0, SIZEOF_FLOW_STRUCT);
      memset(src, 0, SIZEOF_ID_STRUCT);
      memset(dst, 0, SIZEOF_ID_STRUCT);

      ndpi_detection_process_packet(ndpi_info_mod, flow2, data, cut, 0,
                                    src, dst);
      /* re-enter via the extra-packet/query path as well */
      ndpi_detection_process_packet(ndpi_info_mod, flow2, data, cut, 0,
                                    src, dst);

      ndpi_free_flow(flow2);
    }
  }

  return 0;
}
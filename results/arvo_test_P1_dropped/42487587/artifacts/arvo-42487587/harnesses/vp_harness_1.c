#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Root-cause harness for the QUIC CHLO -> http_process_user_agent
 * heap-buffer-overflow.
 *
 * Root cause: process_chlo() computes
 *     len = offset - prev_offset;
 * and passes &crypto_data[tag_offset_start + prev_offset] with 'len'
 * directly to http_process_user_agent() as ua_ptr/ua_ptr_len. The guard
 * only checks (tag_offset_start + prev_offset + len < crypto_data_len),
 * but 'len' is a u_int32_t truncated/forwarded into a u_int16_t
 * ua_ptr_len, and http_process_user_agent then strncpy()s up to
 * ndpi_min(ua_ptr_len, 255) bytes out of a buffer whose remaining span
 * may be smaller than what the tag arithmetic implies -> OOB READ.
 *
 * Any input that drives a UAID tag through process_chlo with an
 * attacker-controlled length that overruns the crypto_data buffer is a
 * sibling. We reach it exactly the way the reference target does:
 * ndpi_detection_process_packet() over a raw IP/UDP QUIC packet.
 *
 * To open additional routes around the anchor, we also feed the same
 * parsed flow a second packet (re-entrant / extra-packet path) so the
 * detection state machine re-processes CHLO-derived data, and we vary
 * the id-struct reuse.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src = NULL;
static struct ndpi_id_struct *g_dst = NULL;

static void ensure_init(void) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL)
      return;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    g_src = ndpi_malloc(SIZEOF_ID_STRUCT);
    g_dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ensure_init();
  if (ndpi_info_mod == NULL || g_src == NULL || g_dst == NULL)
    return 0;

  /* Need a minimally plausible IP packet; the dissector itself bails on
     anything < 20 bytes. Keep the PoC's bytes-to-API mapping intact:
     (data, size) go straight in as the raw packet, exactly like the
     reference target, so the recorded CHLO PoC stays a valid seed. */
  if (size < 20)
    return 0;

  /* --- Anchor route: single packet, same mapping as reference --- */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, flow, data, (unsigned short)size,
                                0, g_src, g_dst);

  /* --- Explore route: re-entrant / extra-packet processing on the same
     flow. If the first call detected QUIC (or set check_extra_packets),
     a second identical packet drives ndpi_process_extra_packet() and may
     re-run process_chlo on the same crypto buffer along a different
     state-machine path than the first-packet route. */
  ndpi_detection_process_packet(ndpi_info_mod, flow, data, (unsigned short)size,
                                1, g_src, g_dst);

  ndpi_free_flow(flow);

  /* --- Explore route: fresh flow, swapped id-struct roles, so the
     guessed-protocol / server_id defaulting takes a different branch
     before reaching check_ndpi_udp_flow_func -> ndpi_search_quic. */
  {
    struct ndpi_flow_struct *flow2 = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (flow2 != NULL) {
      memset(flow2, 0, SIZEOF_FLOW_STRUCT);
      memset(g_src, 0, SIZEOF_ID_STRUCT);
      memset(g_dst, 0, SIZEOF_ID_STRUCT);
      ndpi_detection_process_packet(ndpi_info_mod, flow2, data,
                                    (unsigned short)size, 2, g_dst, g_src);
      ndpi_free_flow(flow2);
    }
  }

  return 0;
}
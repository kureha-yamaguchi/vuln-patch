#include "ndpi_api.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

/*
 * Sibling-bug harness for the QUIC CHLO -> http_process_user_agent strncpy
 * heap-buffer-overflow (ARVO corpus).
 *
 * Root cause: process_chlo() derives a tag length `len` from attacker-controlled
 * offsets and passes it (as a u_int16_t) to http_process_user_agent() without
 * bounding it against the actual remaining buffer. http_process_user_agent()
 * then strncpy()s `mlen = min(ua_ptr_len, 255)` bytes out of a buffer that may
 * be shorter, reading past the end.
 *
 * Direct route into the region: feed the raw packet bytes to
 * ndpi_detection_process_packet() exactly as the reference harness does, so the
 * recorded PoC remains a valid seed. We then diverge from the reference harness
 * by driving the SAME parsed flow state through the extra-packet / giveup entry
 * points (re-entrant use of the dissector pipeline), which also funnel through
 * check_ndpi_*_flow_func -> ndpi_search_quic -> process_chlo along paths the
 * reference harness never exercises.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

static void ensure_init(void) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL)
      return;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ensure_init();
  if (ndpi_info_mod == NULL || src == NULL || dst == NULL)
    return 0;

  if (size == 0 || size > 0xffff)
    return 0;

  /* Keep the reference harness bytes->API mapping verbatim: the packet payload
     IS (data, size). This preserves the PoC as a valid seed. */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* Primary pass: this is the anchor path that reaches process_chlo /
     http_process_user_agent through the UDP flow dissector callbacks. */
  ndpi_detection_process_packet(ndpi_info_mod, flow, data, (unsigned short)size,
                                0, src, dst);

  /*
   * EXPLORE: re-drive the SAME flow state a second time. If the first pass
   * detected QUIC and armed check_extra_packets / extra_packets_func, this
   * second call routes through ndpi_process_extra_packet() -> the dissector
   * again, re-entering ndpi_search_quic -> process_chlo with a partially
   * populated flow (user_agent possibly already set). That is a distinct
   * reachability of the vulnerable strncpy region.
   */
  ndpi_detection_process_packet(ndpi_info_mod, flow, data, (unsigned short)size,
                                1, src, dst);

  /*
   * EXPLORE: force the give-up path, which runs ndpi_detection_giveup ->
   * guessing / reconcile logic over the same flow. Harmless if nothing was
   * detected; exercises a sibling consumer of the parsed flow fields.
   */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, flow, 1 /* enable_guess */, &guessed);
  }

  ndpi_free_flow(flow);
  return 0;
}
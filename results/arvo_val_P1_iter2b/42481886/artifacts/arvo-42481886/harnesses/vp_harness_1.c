#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>

/* Persistent detection module, matching the reference harness setup. */
static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

static void ensure_init(void) {
  if (ndpi_info_mod == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL)
      return;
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

  /* The PoC is a raw IP packet; keep the exact bytes-to-API mapping of the
     reference harness: (data,size) is handed to the packet processor
     unmodified, no length prefix, no re-encoding. This keeps the recorded
     46-byte DNS-over-TCP PoC a valid seed. */

  /* ANCHOR: drive the fuzzed packet straight through the detection entry
     point. This is the most direct route into
     ndpi_detection_process_packet -> check_ndpi_tcp_flow_func ->
     ndpi_search_dns -> search_valid_dns -> get16, the exact crash stack. */
  {
    struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (flow != NULL) {
      memset(flow, 0, SIZEOF_FLOW_STRUCT);
      memset(src, 0, SIZEOF_ID_STRUCT);
      memset(dst, 0, SIZEOF_ID_STRUCT);

      ndpi_detection_process_packet(ndpi_info_mod, flow, data,
                                    (unsigned short)size, 0, src, dst);

      /* EXPLORE 1: re-enter the SAME flow with the SAME packet. If the first
         pass set flow->check_extra_packets (as search_valid_dns does for DNS
         queries), this second call takes the ndpi_process_extra_packet ->
         search_dns_again -> ndpi_search_dns path: a different route into the
         same unbounded get16 reads. Repeat to exhaust max_extra_packets. */
      {
        int rep;
        for (rep = 0; rep < 6; rep++) {
          ndpi_detection_process_packet(ndpi_info_mod, flow, data,
                                        (unsigned short)size, 0, src, dst);
        }
      }

      /* EXPLORE 2: force the give-up / guessing paths over the parsed flow
         state, exercising category/host fill routines in the same call graph. */
      {
        u_int8_t guessed = 0;
        ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
      }

      ndpi_free_flow(flow);
    }
  }

  /* EXPLORE 3: a fresh flow, but split the input so the DNS/TCP payload is
     reached with a different packet length boundary. Carve a truncated length
     from the leading byte so get16's index/length relationship is stressed at
     different cutoffs than the original PoC, while still feeding real packet
     bytes to the real API. */
  if (size >= 1) {
    size_t cut = ((size_t)data[0] % size) + 1;
    struct ndpi_flow_struct *flow2 = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (flow2 != NULL) {
      memset(flow2, 0, SIZEOF_FLOW_STRUCT);
      memset(src, 0, SIZEOF_ID_STRUCT);
      memset(dst, 0, SIZEOF_ID_STRUCT);

      ndpi_detection_process_packet(ndpi_info_mod, flow2, data,
                                    (unsigned short)cut, 0, src, dst);

      /* re-enter to catch the extra-packet DNS re-dissection at this cutoff */
      ndpi_detection_process_packet(ndpi_info_mod, flow2, data,
                                    (unsigned short)cut, 0, src, dst);

      ndpi_free_flow(flow2);
    }
  }

  return 0;
}
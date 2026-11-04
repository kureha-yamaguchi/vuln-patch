#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src;
static struct ndpi_id_struct *g_dst;

static void ensure_init(void) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    g_src = ndpi_malloc(SIZEOF_ID_STRUCT);
    g_dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }
}

/*
 * Process one packet buffer through the real API and capture the host name the
 * DNS dissector extracted into flow->host_server_name. Returns a malloc'd copy
 * of the extracted name (never NULL), caller frees. Length written to *out_len.
 *
 * The buffer handed to the library is a FRESH heap allocation sized exactly to
 * the packet so ASan guards sit immediately after the last byte, exactly as in
 * the reference harness / PoC. We vary the allocation's leading pad so the
 * payload lands at a different heap offset between the two runs; a correct,
 * bounds-respecting parser must extract the identical name regardless.
 */
static char *run_once(const uint8_t *data, size_t size, size_t lead_pad,
                      size_t *out_len) {
  ensure_init();

  /* Place the packet at the end of a freshly sized allocation so that the last
     packet byte is adjacent to the redzone (preserve the PoC's over-read
     geometry), with an optional leading pad to shift heap alignment. */
  uint8_t *buf = (uint8_t *)malloc(lead_pad + size);
  if (!buf) { *out_len = 0; return strdup(""); }
  if (lead_pad) memset(buf, 0, lead_pad);
  memcpy(buf + lead_pad, data, size);

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  /* Same byte-to-API mapping as the reference harness: (data,size) straight in,
     no prefix, no re-encoding. The buffer pointer passed is buf+lead_pad which
     references exactly 'size' valid bytes. */
  ndpi_detection_process_packet(ndpi_info_mod, flow,
                                buf + lead_pad, (unsigned short)size,
                                0, g_src, g_dst);

  /* Capture the extracted host name (DNS query path writes it here). */
  size_t n = strnlen((const char *)flow->host_server_name,
                     sizeof(flow->host_server_name));
  char *copy = (char *)malloc(n + 1);
  if (copy) { memcpy(copy, flow->host_server_name, n); copy[n] = '\0'; }
  *out_len = n;

  ndpi_free_flow(flow);
  free(buf);
  return copy ? copy : strdup("");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size == 0 || size > 1500)
    return 0;

  ensure_init();

  /* ---- NEW ROUTE: exercise ndpi_int_reset_packet_protocol directly ----
     This public-reachable region function is not touched by any accepted
     harness. Drive it on a fresh packet struct before the main processing,
     so on the fixed build the fuzzer gets to explore from this state. */
  {
    struct ndpi_flow_struct *rflow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    memset(rflow, 0, SIZEOF_FLOW_STRUCT);
    ndpi_int_reset_packet_protocol(&rflow->packet);
    ndpi_free_flow(rflow);
  }

  /* ---- Run A: PoC geometry (payload adjacent to redzone, no pad) ----
     This preserves the exact reference mapping; the seeded PoC reaches the
     DNS query branch and the unchecked get16 along the H3 extraction region. */
  size_t len_a = 0;
  char *name_a = run_once(data, size, 0, &len_a);

  /* ---- Run B: same bytes, payload shifted by a leading heap pad ----
     A bounds-respecting parser extracts the identical name. If the parser
     over-reads past payload_packet_len, the trailing bytes it (mis)reads can
     differ between the two heap placements, producing divergent output even
     when ASan does not fire (e.g. the over-read lands in still-mapped heap). */
  size_t len_b = 0;
  char *name_b = run_once(data, size, 16, &len_b);

  /* Metamorphic oracle: equivalent inputs must map to equal extracted names. */
  if (name_a && name_b) {
    if (len_a != len_b || memcmp(name_a, name_b, len_a) != 0) {
      fprintf(stderr,
              "[oracle:dns_name_placement] extracted host name differs under "
              "heap relocation of identical packet (lenA=%zu lenB=%zu)\n",
              len_a, len_b);
      free(name_a);
      free(name_b);
      abort();
    }
  }

  free(name_a);
  free(name_b);
  return 0;
}
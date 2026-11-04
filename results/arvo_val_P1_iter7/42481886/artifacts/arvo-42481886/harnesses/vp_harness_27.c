#include "ndpi_api.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* Build an IPv4 + UDP LLMNR (dest port 5355) packet in-harness.
 * Fixed scaffold forces the library into the LLMNR branch of
 * ndpi_search_dns -> search_valid_dns; the fuzzer owns the DNS
 * header flag/count fields and the question-name bytes (including
 * the position of the terminating 0x00), so it can push the name
 * terminator to/near the packet end and make get16() over-read. */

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

  /* We need at least a few control bytes plus some room for a DNS header. */
  if (size < 4) return 0;

  const size_t IP_HDR = 20;
  const size_t UDP_HDR = 8;
  const size_t DNS_HDR = 12; /* sizeof(struct ndpi_dns_packet_header) */

  /* Carve controlling fields from the first bytes of the fuzz input.
   * Give the fuzzer the full range of these so it can explore the
   * query/reply/update branch selection and the record counts. */
  uint16_t dns_flags   = (uint16_t)((data[0] << 8) | data[1]);
  uint16_t num_queries = (uint16_t)((data[2] << 8) | data[3]);

  /* The remaining bytes become the DNS question area (name + type + class
   * region). The fuzzer owns where the 0x00 terminator lands relative to
   * the packet end, which is exactly what drives get16() past the buffer. */
  const uint8_t *qbody = data + 4;
  size_t qbody_len = size - 4;

  /* Total DNS message length. Must be > DNS_HDR so ndpi_search_dns enters. */
  size_t dns_len = DNS_HDR + qbody_len;

  size_t pkt_len = IP_HDR + UDP_HDR + dns_len;
  if (pkt_len > 65535) return 0; /* IPv4 total length is 16-bit */

  uint8_t *pkt = (uint8_t *)malloc(pkt_len);
  if (pkt == NULL) return 0;
  memset(pkt, 0, pkt_len);

  /* ---- IPv4 header (20 bytes) ---- */
  pkt[0] = 0x45;                      /* version 4, IHL 5 */
  pkt[1] = 0x00;                      /* DSCP/ECN */
  pkt[2] = (uint8_t)((pkt_len >> 8) & 0xff);  /* total length hi */
  pkt[3] = (uint8_t)(pkt_len & 0xff);         /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;       /* identification */
  pkt[6] = 0x00; pkt[7] = 0x00;       /* flags/frag */
  pkt[8] = 0x40;                      /* TTL */
  pkt[9] = 0x11;                      /* protocol = 17 (UDP) */
  pkt[10] = 0x00; pkt[11] = 0x00;     /* header checksum (unchecked) */
  /* src addr */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst addr (LLMNR multicast-ish; value does not gate the branch) */
  pkt[16] = 224; pkt[17] = 0; pkt[18] = 0; pkt[19] = 252;

  /* ---- UDP header (8 bytes) ---- */
  /* source port: arbitrary; destination port 5355 (LLMNR) selects the
   * LLMNR route in ndpi_search_dns (d_port == 5355). */
  pkt[20] = 0x80; pkt[21] = 0x00;     /* source port 0x8000 */
  pkt[22] = (uint8_t)((5355 >> 8) & 0xff); /* dest port hi */
  pkt[23] = (uint8_t)(5355 & 0xff);        /* dest port lo = 5355 */
  pkt[24] = (uint8_t)((dns_len >> 8) & 0xff); /* UDP length hi */
  pkt[25] = (uint8_t)(dns_len & 0xff);        /* UDP length lo */
  pkt[26] = 0x00; pkt[27] = 0x00;     /* UDP checksum (unchecked) */

  /* ---- DNS / LLMNR header (12 bytes) ---- */
  size_t d = IP_HDR + UDP_HDR;
  pkt[d + 0] = 0x12; pkt[d + 1] = 0x34;                 /* transaction id */
  pkt[d + 2] = (uint8_t)((dns_flags >> 8) & 0xff);      /* flags hi (fuzzed) */
  pkt[d + 3] = (uint8_t)(dns_flags & 0xff);             /* flags lo (fuzzed) */
  pkt[d + 4] = (uint8_t)((num_queries >> 8) & 0xff);    /* qdcount hi (fuzzed) */
  pkt[d + 5] = (uint8_t)(num_queries & 0xff);           /* qdcount lo (fuzzed) */
  /* ancount / nscount / arcount: leave the fuzzer's body bytes influence
   * nothing here but keep them zero so the query branch condition
   * (num_answers==0 && authority_rrs==0) can be satisfied. The reply
   * branch is still reachable when flags select QR=1. */
  pkt[d + 6] = 0x00; pkt[d + 7] = 0x00;  /* ancount */
  pkt[d + 8] = 0x00; pkt[d + 9] = 0x00;  /* nscount */
  pkt[d + 10] = 0x00; pkt[d + 11] = 0x00;/* arcount */

  /* ---- DNS question body (fuzzer-owned) ---- */
  if (qbody_len > 0)
    memcpy(pkt + d + DNS_HDR, qbody, qbody_len);

  /* ---------- Route 1: the anchored dissection ---------- */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) { free(pkt); return 0; }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_protocol r1 = ndpi_detection_process_packet(ndpi_info_mod, flow,
                                                   pkt, (unsigned short)pkt_len,
                                                   0, src, dst);
  uint8_t is_query_1 = flow->protos.dns.is_query;

  /* New route: force a giveup/guess pass through ndpi_detection_giveup,
   * which no accepted harness drives with enable_guess on this flow state.
   * This exercises ndpi_guess_host_protocol_id / category-fill paths on
   * the same parsed LLMNR state. */
  uint8_t guessed = 0;
  ndpi_protocol r2 = ndpi_detection_giveup(ndpi_info_mod, flow,
                                           1 /* enable_guess */, &guessed);
  (void)r1; (void)r2;

  ndpi_free_flow(flow);

  /* ---------- Route 2: determinism oracle ----------
   * Re-run the identical packet through a fresh flow. A correct dissector
   * must classify the same bytes the same way: the is_query verdict for
   * an LLMNR/DNS query must be stable across identical input. This catches
   * a fix that merely masks the overflow symptom while leaving the parse
   * state inconsistent (a wrong-output sibling of the crash). */
  struct ndpi_flow_struct *flow2 = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow2 != NULL) {
    memset(flow2, 0, SIZEOF_FLOW_STRUCT);
    memset(src, 0, SIZEOF_ID_STRUCT);
    memset(dst, 0, SIZEOF_ID_STRUCT);

    ndpi_detection_process_packet(ndpi_info_mod, flow2,
                                  pkt, (unsigned short)pkt_len,
                                  0, src, dst);
    uint8_t is_query_2 = flow2->protos.dns.is_query;

    if (is_query_1 != is_query_2) {
      fprintf(stderr,
              "[oracle:dns-determinism] identical LLMNR packet produced "
              "is_query=%u then is_query=%u\n",
              (unsigned)is_query_1, (unsigned)is_query_2);
      ndpi_free_flow(flow2);
      free(pkt);
      abort();
    }

    ndpi_free_flow(flow2);
  }

  free(pkt);
  return 0;
}
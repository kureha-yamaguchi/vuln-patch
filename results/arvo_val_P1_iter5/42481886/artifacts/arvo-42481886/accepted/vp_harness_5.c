#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* Minimal IPv4 + UDP headers, defined locally so we only rely on
   wire-layout constants, not internal structs. */
#define IP_HDR_LEN  20
#define UDP_HDR_LEN 8

static void init_once(void) {
  if (ndpi_info_mod == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if (ndpi_info_mod == NULL || src == NULL || dst == NULL)
    return 0;

  /* We need at least a handful of bytes to form a DNS-ish payload body.
     The fuzzer owns the whole payload body; we only fix the L3/L4 framing
     so that ndpi takes the LLMNR (d_port 5355) UDP branch. */
  if (size < 4)
    return 0;

  /* The DNS/LLMNR body comes straight from the fuzz bytes. The library
     reads flow->packet.payload[...] from here; the controlling fields
     (flags for query/response select, num_queries/num_answers, the '\0'
     label terminator position) all live inside this body and are left
     entirely to the fuzzer. */
  size_t body_len = size;

  /* Total packet = IP header + UDP header + body. Cap to a sane bound to
     keep executions fast and lengths representable in the 16-bit fields. */
  if (body_len > 1500)
    body_len = 1500;

  size_t pkt_len = IP_HDR_LEN + UDP_HDR_LEN + body_len;
  uint8_t *pkt = (uint8_t *)malloc(pkt_len);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, pkt_len);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;               /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;               /* DSCP/ECN */
  pkt[2] = (uint8_t)((pkt_len >> 8) & 0xff);  /* total length hi */
  pkt[3] = (uint8_t)(pkt_len & 0xff);         /* total length lo */
  /* id / flags / frag = 0 */
  pkt[8]  = 0x40;              /* TTL */
  pkt[9]  = 17;                /* protocol = UDP */
  /* checksum left 0 (ndpi does not validate) */
  /* src addr */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst addr (LLMNR multicast-ish, value not important to the parser) */
  pkt[16] = 224; pkt[17] = 0; pkt[18] = 0; pkt[19] = 252;

  /* ---- UDP header ---- */
  uint16_t sport = 1234;
  uint16_t dport = 5355;       /* LLMNR -> forces the d_port==5355 branch */
  pkt[20] = (uint8_t)((sport >> 8) & 0xff);
  pkt[21] = (uint8_t)(sport & 0xff);
  pkt[22] = (uint8_t)((dport >> 8) & 0xff);
  pkt[23] = (uint8_t)(dport & 0xff);
  {
    uint16_t udp_len = (uint16_t)(UDP_HDR_LEN + body_len);
    pkt[24] = (uint8_t)((udp_len >> 8) & 0xff);
    pkt[25] = (uint8_t)(udp_len & 0xff);
  }
  /* udp checksum left 0 */

  /* ---- Body (DNS/LLMNR message) comes from the fuzz input verbatim ---- */
  memcpy(pkt + IP_HDR_LEN + UDP_HDR_LEN, data, body_len);

  /* Fresh flow per input. */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* ANCHOR: drive the LLMNR UDP packet through the real public entry.
     This reaches ndpi_search_dns -> search_valid_dns (the initial
     memcpy of the DNS header at payload_offset 0) and, for query bodies,
     get16 via the query branch. */
  ndpi_detection_process_packet(ndpi_info_mod, flow,
                                pkt, (unsigned short)pkt_len,
                                0, src, dst);

  /* NEW ROUTE: ndpi_search_dns sets flow->check_extra_packets and
     flow->extra_packets_func = search_dns_again for queries. Feed the
     same packet back through the dedicated extra-packet API so execution
     re-enters the DNS dissector via search_dns_again -> ndpi_search_dns,
     a re-entrant path no accepted harness exercises. Drive the input
     through it on BOTH vulnerable and fixed builds. */
  if (flow->check_extra_packets) {
    ndpi_process_extra_packet(ndpi_info_mod, flow,
                              pkt, (unsigned short)pkt_len,
                              0, src, dst);
    /* A second follow-up to probe the re-entrant loop guard. */
    ndpi_process_extra_packet(ndpi_info_mod, flow,
                              pkt, (unsigned short)pkt_len,
                              0, src, dst);
  }

  /* Also exercise the giveup path (already used elsewhere but harmless),
     then the metamorphic flag-consistency oracle. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
  }

  /* Oracle: if the dissector classified this as LLMNR/DNS as a *query*,
     then is_query must be consistent with check_extra_packets having been
     requested. The query branch in ndpi_search_dns always arms the extra
     packet callback; a correct implementation never reports is_query on a
     DNS/LLMNR flow without having set the follow-up machinery. */
  if ((flow->detected_protocol_stack[0] == NDPI_PROTOCOL_LLMNR ||
       flow->detected_protocol_stack[1] == NDPI_PROTOCOL_LLMNR ||
       flow->detected_protocol_stack[0] == NDPI_PROTOCOL_DNS ||
       flow->detected_protocol_stack[1] == NDPI_PROTOCOL_DNS)) {
    if (flow->protos.dns.is_query && !flow->check_extra_packets) {
      fprintf(stderr,
              "[oracle:dns_query_extra] is_query set without extra-packet arming\n");
      abort();
    }
  }

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
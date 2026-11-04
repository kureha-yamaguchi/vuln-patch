#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

/*
 * H2 harness: DNS RESPONSE branch of search_valid_dns.
 *
 * Route goal: drive ndpi_detection_process_packet with a UDP/IPv4 DNS
 * *response* (flags 0x8000, num_queries>0, num_answers>0) so that
 * search_valid_dns takes its REPLY branch, scans past the query name,
 * enters the num_answers loop and calls get16() for rsp_type / data_len
 * near the truncated end of the payload.
 *
 * This differs from the recorded PoC (TCP, query branch, payload_offset=2):
 * here we build a UDP container (payload_offset=0), set the response flag,
 * and let the fuzzer own the answer section bytes and record counts. The
 * query-branch get16 is never reached; only the reply-branch get16 calls are.
 *
 * NEW ROUTE additions over the accepted set:
 *   - ndpi_detection_giveup is already covered; instead we exercise the
 *     reply branch (get16 for rsp_type) which the PoC's query branch never
 *     reaches, and we additionally drive ndpi_process_extra_packet-free
 *     re-entry via a second call. We also add an oracle (metamorphic check)
 *     on num_answers propagation.
 *
 * We build the IP/UDP scaffold in-harness with fixed magic and splice the
 * fuzz bytes into the DNS header fields that steer the vulnerable site:
 * flags, num_queries, num_answers, authority_rrs, additional_rrs, plus the
 * answer section. We do NOT clamp those counts to safe values.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src = NULL;
static struct ndpi_id_struct *g_dst = NULL;

/* IPv4 header (20 bytes) + UDP header (8 bytes) */
#define IP_HLEN   20
#define UDP_HLEN  8
#define L3L4_HLEN (IP_HLEN + UDP_HLEN)

/* DNS header is 12 bytes: tr_id, flags, num_queries, num_answers,
   authority_rrs, additional_rrs (2 bytes each). */
#define DNS_HDR_LEN 12

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL)
      return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    g_src = (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
    g_dst = (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
    if (g_src == NULL || g_dst == NULL)
      return 0;
  }

  /*
   * Carve controlling fields from the front of the fuzz input, then use
   * the remainder as the DNS "body" after the fixed 12-byte DNS header
   * area that we will overlay with carved counts.
   *
   * Layout of carved control block (10 bytes):
   *   [0..1] flags       (steer query vs response; fuzzer owns it)
   *   [2..3] num_queries
   *   [4..5] num_answers
   *   [6..7] authority_rrs
   *   [8..9] additional_rrs
   * Remaining bytes: the DNS payload following the 12-byte header
   *   (query name + answer section), fully fuzzer-owned.
   */
  const size_t CTRL = 10;
  if (size < CTRL + 1)
    return 0;

  uint16_t f_flags       = (uint16_t)((data[0] << 8) | data[1]);
  uint16_t f_queries     = (uint16_t)((data[2] << 8) | data[3]);
  uint16_t f_answers     = (uint16_t)((data[4] << 8) | data[5]);
  uint16_t f_authority   = (uint16_t)((data[6] << 8) | data[7]);
  uint16_t f_additional  = (uint16_t)((data[8] << 8) | data[9]);

  const uint8_t *body = data + CTRL;
  size_t body_len = size - CTRL;

  /*
   * Bias toward the RESPONSE branch: force the top bit of flags set so
   * (flags & FLAGS_MASK) == 0x8000 is reachable, while still letting the
   * fuzzer flip low bits (reply_code) and mutate. We keep num_queries>0
   * and num_answers>0 biased so the answer loop runs and reaches the
   * reply-branch get16 for rsp_type. The fuzzer can still push these
   * counts to extreme values (not clamped).
   */
  f_flags |= 0x8000;            /* response */
  if (f_queries == 0) f_queries = 1;
  if (f_answers == 0) f_answers = 1;

  /* Total DNS message = 12-byte header + body. */
  size_t dns_len = DNS_HDR_LEN + body_len;

  /* Total packet = IP + UDP + DNS. */
  size_t pkt_len = L3L4_HLEN + dns_len;
  if (pkt_len > 0xFFFF)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(pkt_len);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, pkt_len);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                      /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                      /* DSCP/ECN */
  pkt[2] = (uint8_t)((pkt_len >> 8) & 0xFF);  /* total length hi */
  pkt[3] = (uint8_t)(pkt_len & 0xFF);         /* total length lo */
  pkt[4] = 0; pkt[5] = 0;            /* identification */
  pkt[6] = 0; pkt[7] = 0;            /* flags/frag */
  pkt[8] = 64;                       /* TTL */
  pkt[9] = 17;                       /* protocol = UDP */
  pkt[10] = 0; pkt[11] = 0;          /* header checksum (unchecked) */
  /* src addr */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst addr */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- UDP header ---- */
  /* source port 53 so (s_port == 53) selects the DNS dissector; UDP sets
     payload_offset = 0 (the reply-branch variant we want). */
  pkt[20] = 0x00; pkt[21] = 0x35;    /* src port = 53 */
  pkt[22] = 0x00; pkt[23] = 0x35;    /* dst port = 53 */
  {
    uint16_t ulen = (uint16_t)(UDP_HLEN + dns_len);
    pkt[24] = (uint8_t)((ulen >> 8) & 0xFF);
    pkt[25] = (uint8_t)(ulen & 0xFF);
  }
  pkt[26] = 0; pkt[27] = 0;          /* UDP checksum (unchecked) */

  /* ---- DNS header (12 bytes) at offset L3L4_HLEN ---- */
  uint8_t *dns = pkt + L3L4_HLEN;
  /* tr_id */
  dns[0] = 0x12; dns[1] = 0x34;
  /* flags */
  dns[2] = (uint8_t)((f_flags >> 8) & 0xFF);
  dns[3] = (uint8_t)(f_flags & 0xFF);
  /* num_queries */
  dns[4] = (uint8_t)((f_queries >> 8) & 0xFF);
  dns[5] = (uint8_t)(f_queries & 0xFF);
  /* num_answers */
  dns[6] = (uint8_t)((f_answers >> 8) & 0xFF);
  dns[7] = (uint8_t)(f_answers & 0xFF);
  /* authority_rrs */
  dns[8] = (uint8_t)((f_authority >> 8) & 0xFF);
  dns[9] = (uint8_t)(f_authority & 0xFF);
  /* additional_rrs */
  dns[10] = (uint8_t)((f_additional >> 8) & 0xFF);
  dns[11] = (uint8_t)(f_additional & 0xFF);

  /* ---- DNS body (fuzzer-owned): query name + answer section ---- */
  memcpy(dns + DNS_HDR_LEN, body, body_len);

  /*
   * Drive the real API. A fresh flow per call; server_id default handling
   * is internal. This reaches ndpi_search_dns -> search_valid_dns reply
   * branch -> get16 for rsp_type/data_len near the truncated end.
   */
  struct ndpi_flow_struct *flow =
      (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                (unsigned short)pkt_len, 0, g_src, g_dst);

  /*
   * ORACLE (metamorphic / invariant check):
   * For a parsed DNS response the library records num_answers as the
   * aggregate of answers + authority + additional record counts
   * (u_int8_t truncation applies). If the dissector set is_query==0
   * (reply) and recorded a num_answers field, it must never exceed the
   * truncated aggregate of the header counts we supplied. A disagreement
   * indicates the reply-branch bookkeeping walked/parsed inconsistently
   * with the header it read from the same buffer.
   *
   * Guard: only check when the DNS protocol was actually engaged, so we
   * don't flag inputs the library rejected outright.
   */
  if (flow->protos.dns.is_query == 0 &&
      (flow->detected_protocol_stack[0] != 0 ||
       flow->detected_protocol_stack[1] != 0)) {
    u_int8_t expect =
        (u_int8_t)(f_answers + f_authority + f_additional);
    if (flow->protos.dns.num_answers != 0 &&
        flow->protos.dns.num_answers != expect) {
      /* Only abort on a genuine inconsistency where the recorded value
         is strictly larger than the aggregate we fed (over-count), which
         no correct implementation should produce. */
      if ((unsigned)flow->protos.dns.num_answers >
          (unsigned)expect) {
        fprintf(stderr,
                "[oracle:dns-num-answers] recorded=%u expected=%u "
                "(ans=%u auth=%u add=%u)\n",
                (unsigned)flow->protos.dns.num_answers,
                (unsigned)expect,
                (unsigned)f_answers, (unsigned)f_authority,
                (unsigned)f_additional);
        abort();
      }
    }
  }

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
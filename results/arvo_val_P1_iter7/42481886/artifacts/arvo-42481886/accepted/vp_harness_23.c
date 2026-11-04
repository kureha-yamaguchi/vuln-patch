#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * H1: search_valid_dns DNS-reply branch (QR=1) over TCP.
 *
 * Root cause: search_valid_dns() reaches get16() for rsp_type/data_len in the
 * reply path after advancing x past a name and `x += 4`, guarded only by
 * partial bounds (x+6, x+12) that do not cover every get16().
 *
 * Route: build an IPv4+TCP container with sport=53, splice a DNS header with
 * flags 0x8000 (QR=1 response), num_queries>0 and non-zero num_answers so the
 * reply branch is taken, then let the fuzzer own the name/length/count bytes.
 *
 * NEW ROUTE: after the anchored process_packet call drives the flow through the
 * DNS reply branch, we re-drive the SAME bytes through the public
 * ndpi_detection_giveup() / ndpi_detection_process_packet() extra-packet path,
 * exercising ndpi_process_extra_packet -> search_dns_again -> ndpi_search_dns
 * which no pure-first-packet harness reaches with a QR=1 reply container.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src;
static struct ndpi_id_struct *g_dst;

#define IPH_LEN 20
#define TCPH_LEN 20
#define DNS_HDR_LEN 12
/* TCP DNS has a 2-byte length prefix: payload_offset == 2 */
#define TCP_LEN_PREFIX 2

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    g_src = ndpi_malloc(SIZEOF_ID_STRUCT);
    g_dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /* We need at least some bytes to form a DNS reply body. */
  if (size < 8)
    return 0;

  /*
   * Layout we build:
   *   [20 IPv4][20 TCP][2 TCP-DNS-length][12 DNS header][fuzzed DNS body]
   *
   * The fuzzer owns:
   *   - num_queries / num_answers / authority_rrs / additional_rrs (carved)
   *   - the name bytes + rsp_type + data_len fields (remaining payload)
   * so the reply branch reaches get16() with attacker-controlled x position.
   */

  /* Carve DNS record counts from the first fuzz bytes; give the fuzzer the
   * whole range (do not clamp to "safe"): the reply branch only proceeds if
   * num_queries in 1..NDPI_MAX_DNS_REQUESTS and some answer/auth/add count is
   * in the same range, but we let mutation discover that rather than forcing
   * it, so overflow positions around the bounds are explored. */
  uint16_t num_queries   = (uint16_t)data[0] | ((uint16_t)(data[1] & 0x01) << 8);
  uint16_t num_answers   = (uint16_t)data[2] | ((uint16_t)(data[3] & 0x01) << 8);
  uint16_t authority_rrs = (uint16_t)data[4];
  uint16_t additional_rrs= (uint16_t)data[5];

  /* The remaining fuzz bytes form the DNS body (name + answer records). */
  const uint8_t *body = data + 6;
  size_t body_len = size - 6;

  /* Cap body so total packet stays in unsigned short range. */
  if (body_len > 1200)
    body_len = 1200;

  size_t dns_total = DNS_HDR_LEN + body_len;
  size_t l4_payload = TCP_LEN_PREFIX + dns_total;
  size_t total = IPH_LEN + TCPH_LEN + l4_payload;

  if (total < 20 || total > 65535)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (!pkt)
    return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 */
  pkt[1] = 0x00;                 /* TOS */
  pkt[2] = (uint8_t)((total >> 8) & 0xff);  /* total length hi */
  pkt[3] = (uint8_t)(total & 0xff);         /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;  /* id */
  pkt[6] = 0x00; pkt[7] = 0x00;  /* flags/frag */
  pkt[8] = 0x40;                 /* TTL */
  pkt[9] = 0x06;                 /* protocol = TCP -> payload_offset 2 */
  pkt[10] = 0x00; pkt[11] = 0x00;/* checksum (unverified) */
  /* src/dst addr */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header ---- */
  uint8_t *tcp = pkt + IPH_LEN;
  /* source port 53 so ndpi_search_dns matches (s_port == 53) */
  tcp[0] = 0x00; tcp[1] = 0x35;  /* source port 53 */
  tcp[2] = 0xC0; tcp[3] = 0x00;  /* dest port (arbitrary high) */
  tcp[4] = 0x00; tcp[5] = 0x00; tcp[6] = 0x00; tcp[7] = 0x00; /* seq */
  tcp[8] = 0x00; tcp[9] = 0x00; tcp[10] = 0x00; tcp[11] = 0x00; /* ack */
  tcp[12] = 0x50;                /* data offset 5 (20 bytes), no options */
  tcp[13] = 0x18;                /* PSH+ACK */
  tcp[14] = 0xff; tcp[15] = 0xff;/* window */
  tcp[16] = 0x00; tcp[17] = 0x00;/* checksum */
  tcp[18] = 0x00; tcp[19] = 0x00;/* urg ptr */

  /* ---- TCP-DNS 2-byte length prefix (payload_offset) ---- */
  uint8_t *l4 = pkt + IPH_LEN + TCPH_LEN;
  l4[0] = (uint8_t)((dns_total >> 8) & 0xff);
  l4[1] = (uint8_t)(dns_total & 0xff);

  /* ---- DNS header at payload_offset 2 ---- */
  uint8_t *dns = l4 + TCP_LEN_PREFIX;
  /* tr_id */
  dns[0] = 0x12; dns[1] = 0x34;
  /* flags: 0x8000 => QR=1 response; reply_code taken from low nibble (carved) */
  dns[2] = 0x80; dns[3] = (uint8_t)(data[1] & 0x0f);
  /* num_queries */
  dns[4] = (uint8_t)((num_queries >> 8) & 0xff);
  dns[5] = (uint8_t)(num_queries & 0xff);
  /* num_answers */
  dns[6] = (uint8_t)((num_answers >> 8) & 0xff);
  dns[7] = (uint8_t)(num_answers & 0xff);
  /* authority_rrs */
  dns[8] = 0x00; dns[9] = (uint8_t)(authority_rrs & 0xff);
  /* additional_rrs */
  dns[10] = 0x00; dns[11] = (uint8_t)(additional_rrs & 0xff);

  /* DNS body (name + records) straight from fuzz bytes */
  if (body_len > 0)
    memcpy(dns + DNS_HDR_LEN, body, body_len);

  /* ---- Drive the real public API ---- */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!flow) {
    free(pkt);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  /* First packet: reaches search_valid_dns reply branch -> get16 anchor. */
  ndpi_detection_process_packet(ndpi_info_mod, flow,
                                pkt, (unsigned short)total,
                                0, g_src, g_dst);

  /*
   * NEW ROUTE: feed the same container again. If the first packet set a
   * protocol and check_extra_packets, the second call goes through
   * ndpi_process_extra_packet -> search_dns_again -> ndpi_search_dns, a path
   * not driven by a single-packet harness, exercising the reply branch again
   * with the flow already in a detected state.
   */
  ndpi_detection_process_packet(ndpi_info_mod, flow,
                                pkt, (unsigned short)total,
                                1, g_src, g_dst);

  /* And finish with a public giveup call (not reached via single process). */
  u_int8_t guessed = 0;
  ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
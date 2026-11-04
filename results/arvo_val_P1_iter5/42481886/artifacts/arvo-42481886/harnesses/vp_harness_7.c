#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src;
static struct ndpi_id_struct *g_dst;

/* Build an IPv4 + TCP + (TCP-DNS length prefix) + DNS-query packet.
 * The DNS body bytes are owned by the fuzzer. flags are forced to 0x0000
 * (query), num_queries=1, num_answers/authority_rrs=0 so search_valid_dns
 * takes the query branch and runs the terminator scan + get16 read.
 *
 * tcp_len_prefix: value written into the 2-byte TCP-DNS length field.
 * This is skipped by payload_offset=2; its value should not change the
 * parsed query_type (metamorphic invariant).
 */
static ndpi_protocol run_one(const uint8_t *body, size_t body_len,
                             uint16_t tcp_len_prefix) {
  /* headers: 20 (IP) + 20 (TCP) + 2 (TCP-DNS len) */
  size_t hdr = 20 + 20 + 2;
  size_t total = hdr + body_len;
  uint8_t *pkt = (uint8_t *)malloc(total);
  ndpi_protocol res;
  memset(&res, 0, sizeof(res));
  if (pkt == NULL)
    return res;

  memset(pkt, 0, hdr);

  /* ---- IPv4 header (20 bytes) ---- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 */
  pkt[1] = 0x00;                 /* TOS */
  pkt[2] = (uint8_t)((total >> 8) & 0xff);  /* total length hi */
  pkt[3] = (uint8_t)(total & 0xff);         /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;  /* id */
  pkt[6] = 0x00; pkt[7] = 0x00;  /* flags/frag */
  pkt[8] = 0x40;                 /* TTL */
  pkt[9] = 0x06;                 /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;/* checksum (ignored) */
  /* src ip 1.2.3.4 */
  pkt[12] = 1; pkt[13] = 2; pkt[14] = 3; pkt[15] = 4;
  /* dst ip 5.6.7.8 */
  pkt[16] = 5; pkt[17] = 6; pkt[18] = 7; pkt[19] = 8;

  /* ---- TCP header (20 bytes), offset 20 ---- */
  /* src port */
  pkt[20] = 0x30; pkt[21] = 0x39;      /* 12345 */
  /* dst port = 53 (0x0035) */
  pkt[22] = 0x00; pkt[23] = 0x35;
  /* seq */
  pkt[24] = 0; pkt[25] = 0; pkt[26] = 0; pkt[27] = 1;
  /* ack */
  pkt[28] = 0; pkt[29] = 0; pkt[30] = 0; pkt[31] = 0;
  /* data offset = 5 (20 bytes) in high nibble */
  pkt[32] = 0x50;
  pkt[33] = 0x18;                      /* flags PSH|ACK */
  pkt[34] = 0xff; pkt[35] = 0xff;      /* window */
  pkt[36] = 0x00; pkt[37] = 0x00;      /* checksum */
  pkt[38] = 0x00; pkt[39] = 0x00;      /* urgent ptr */

  /* ---- TCP-DNS 2-byte length prefix at offset 40 ---- */
  pkt[40] = (uint8_t)((tcp_len_prefix >> 8) & 0xff);
  pkt[41] = (uint8_t)(tcp_len_prefix & 0xff);

  /* ---- DNS message body at offset 42 ---- */
  if (body_len > 0)
    memcpy(pkt + hdr, body, body_len);

  struct ndpi_flow_struct *flow =
      (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) {
    free(pkt);
    return res;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  res = ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                      (unsigned short)total, 0, g_src, g_dst);

  /* NEW ROUTE: force a giveup pass over the same flow. This drives
   * ndpi_detection_giveup -> ndpi_fill_protocol_category /
   * ndpi_guess_host_protocol_id etc., region functions not reached by
   * the plain process-packet harness, over state produced by the DNS
   * query dissection. */
  {
    u_int8_t guessed = 0;
    ndpi_protocol gup =
        ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
    (void)gup;
  }

  /* Capture the DNS-parsed query_type for the metamorphic check below. */
  uint16_t qtype = flow->protos.dns.query_type;

  ndpi_free_flow(flow);
  free(pkt);

  /* Smuggle query_type out via res.category's unused space is unsafe;
   * instead return it via a side channel using the protocol struct is
   * not available post-free. We re-encode it into res here. */
  res.master_protocol = (u_int16_t)qtype; /* stash for caller comparison */
  return res;
}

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

  /* Need at least a DNS header (12) worth of fuzzer-controlled body. */
  if (size < 12)
    return 0;

  /* Build a 12-byte ndpi_dns_packet_header forcing the query branch,
   * then append fuzzer-owned label bytes.
   *
   * header layout (all network byte order, 2 bytes each):
   *   tr_id, flags, num_queries, num_answers, authority_rrs, additional_rrs
   */
  size_t label_len = size; /* use the whole input as label material */
  size_t body_len = 12 + label_len;
  uint8_t *body = (uint8_t *)malloc(body_len);
  if (body == NULL)
    return 0;

  /* tr_id: fuzzer-controlled */
  body[0] = data[0];
  body[1] = data[1];
  /* flags = 0x0000 -> query branch */
  body[2] = 0x00;
  body[3] = 0x00;
  /* num_queries = 1 (within 1..NDPI_MAX_DNS_REQUESTS) */
  body[4] = 0x00;
  body[5] = 0x01;
  /* num_answers = 0 */
  body[6] = 0x00;
  body[7] = 0x00;
  /* authority_rrs = 0 */
  body[8] = 0x00;
  body[9] = 0x00;
  /* additional_rrs: fuzzer-controlled (doesn't gate the query branch) */
  body[10] = data[10];
  body[11] = data[11];

  /* append the fuzzer bytes as the DNS label region; the terminator
   * position and content are fully controlled, so a '\0' right at the
   * end leaves only 1 byte before the get16 2-byte read. */
  memcpy(body + 12, data, label_len);

  /* TCP-DNS length prefix A derived from fuzz bytes. */
  uint16_t prefix_a = (uint16_t)((data[0] << 8) | data[1]);
  /* TCP-DNS length prefix B: a different (bit-flipped) value. The DNS
   * dissector skips these 2 bytes via payload_offset=2, so the parsed
   * query_type must be identical for both. */
  uint16_t prefix_b = (uint16_t)(~prefix_a);

  ndpi_protocol ra = run_one(body, body_len, prefix_a);
  ndpi_protocol rb = run_one(body, body_len, prefix_b);

  /* Metamorphic oracle: the 2-byte TCP length prefix is consumed by the
   * transport layer and skipped (payload_offset=2) before DNS parsing;
   * it must NOT influence the DNS-parsed query_type. Any correct
   * implementation yields the same query_type for both prefix values. */
  if (ra.master_protocol != rb.master_protocol) {
    fprintf(stderr,
            "[oracle:tcp_len_prefix_affects_qtype] qtype_a=%u qtype_b=%u\n",
            (unsigned)ra.master_protocol, (unsigned)rb.master_protocol);
    abort();
  }

  free(body);
  return 0;
}
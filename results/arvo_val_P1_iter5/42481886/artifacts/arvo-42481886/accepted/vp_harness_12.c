#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/*
 * H3 route: DNS response (flags=0x8000) with num_answers=1, delivered over
 * IPv4+UDP port 53, so search_valid_dns takes the REPLY branch and reaches
 * the data_len get16 / memcpy-into-rsp_addr path.
 *
 * New route into the region relative to the accepted set:
 *   - builds a UDP (not TCP) DNS container, so the dissector takes the
 *     payload_offset=0 / check_ndpi_udp_flow_func path into ndpi_search_dns;
 *   - after detection runs, drives the SAME bytes through the public
 *     ndpi_detection_giveup() entry point (giveup -> ndpi_guess_host_protocol_id
 *     / ndpi_fill_protocol_category), AND through ndpi_get_proto_category(),
 *     which no accepted harness calls, before/around the anchored packet call.
 *
 * The controlling fields of the H3 site (answer rsp_type, data_len, the name
 * consumption and the record counts) are carved directly from the fuzz bytes
 * and given to libFuzzer unclamped, so the fuzzer can push x past
 * payload_packet_len at the data_len get16 or overflow the memcpy.
 */

#define IP_HDR_LEN  20
#define UDP_HDR_LEN 8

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

  /* Need a few control bytes plus some DNS body material. */
  if (size < 8)
    return 0;

  /*
   * Carve the H3-controlling fields from the first fuzz bytes:
   *   data[0..1] -> DNS header flags-ish override (low bits owned by fuzzer)
   *   data[2]    -> num_answers (loop bound, unclamped)
   *   data[3]    -> answer rsp_type low byte (owns the A/AAAA/CNAME branch)
   *   data[4]    -> answer data_len low byte (owns the memcpy / get16 overflow)
   *   data[5]    -> name/padding shaping byte
   * The rest of the input becomes the trailing DNS payload body, so the
   * fuzzer's mutations of the PoC flow straight into the answer region.
   */
  uint8_t c_flags_lo  = data[0];
  uint8_t c_num_ans   = data[2];
  uint8_t c_rsp_type  = data[3];
  uint8_t c_data_len  = data[4];
  uint8_t c_shape     = data[5];

  const uint8_t *body = data + 6;
  size_t body_len = size - 6;

  /* Build the DNS message body:
   *   12-byte header (flags=0x8000 forced -> RESPONSE branch),
   *   num_queries=1, num_answers from fuzzer,
   *   then a short query name + the answer record whose type/len we drive. */

  /* Compose a DNS section we control, then append remaining fuzz bytes. */
  size_t dns_cap = 12 + 64 + body_len;
  uint8_t *dns = (uint8_t *)malloc(dns_cap);
  if (dns == NULL)
    return 0;

  size_t d = 0;
  /* transaction id */
  dns[d++] = 0x12; dns[d++] = 0x34;
  /* flags: force 0x8000 response, let fuzzer own low byte (reply_code) */
  dns[d++] = 0x80; dns[d++] = (uint8_t)(c_flags_lo & 0x0F);
  /* num_queries = 1 */
  dns[d++] = 0x00; dns[d++] = 0x01;
  /* num_answers = fuzzer-controlled (unclamped, loop bound) */
  dns[d++] = 0x00; dns[d++] = c_num_ans;
  /* authority_rrs = 0 */
  dns[d++] = 0x00; dns[d++] = 0x00;
  /* additional_rrs = 0 */
  dns[d++] = 0x00; dns[d++] = 0x00;

  /* Query name: one label of length (c_shape & 0x07) then terminator,
   * followed by qtype+qclass. This shapes the name-skip x advance before
   * the answer loop. */
  uint8_t qlabel = (uint8_t)(c_shape & 0x07);
  dns[d++] = qlabel;
  for (uint8_t i = 0; i < qlabel && d < dns_cap; i++)
    dns[d++] = 'a';
  if (d < dns_cap) dns[d++] = 0x00; /* name terminator */
  if (d + 4 <= dns_cap) {
    dns[d++] = 0x00; dns[d++] = 0x01; /* qtype A */
    dns[d++] = 0x00; dns[d++] = 0x01; /* qclass IN */
  }

  /* Answer record: name (single length byte then term), type, class, ttl,
   * rdlength (fuzzer owned), rdata. Keep it small so the answer sits near
   * the tail of the payload, maximising the chance that the data_len get16
   * or the memcpy runs off the end. */
  if (d + 1 <= dns_cap) dns[d++] = 0x00;          /* name: root (consumed by getNameLength) */
  if (d + 2 <= dns_cap) { dns[d++] = 0x00; dns[d++] = c_rsp_type; } /* TYPE (fuzzer low byte) */
  if (d + 2 <= dns_cap) { dns[d++] = 0x00; dns[d++] = 0x01; }       /* CLASS */
  if (d + 4 <= dns_cap) { dns[d++] = 0x00; dns[d++] = 0x00; dns[d++] = 0x00; dns[d++] = 0x00; } /* TTL */
  if (d + 2 <= dns_cap) { dns[d++] = 0x00; dns[d++] = c_data_len; } /* RDLENGTH (fuzzer owned) */

  /* Append the rest of the fuzz bytes as rdata/padding so mutations reach here. */
  if (body_len > 0) {
    size_t take = body_len;
    if (d + take > dns_cap) take = dns_cap - d;
    memcpy(dns + d, body, take);
    d += take;
  }

  size_t dns_len = d;

  /* Wrap in IPv4 + UDP, dst port 53 so the UDP DNS dissector engages. */
  size_t pkt_len = IP_HDR_LEN + UDP_HDR_LEN + dns_len;
  if (pkt_len > 0xFFFF) {
    free(dns);
    return 0;
  }
  uint8_t *pkt = (uint8_t *)malloc(pkt_len);
  if (pkt == NULL) {
    free(dns);
    return 0;
  }
  memset(pkt, 0, IP_HDR_LEN + UDP_HDR_LEN);

  /* IPv4 header */
  pkt[0] = 0x45;                      /* version 4, IHL 5 */
  pkt[1] = 0x00;
  pkt[2] = (uint8_t)((pkt_len >> 8) & 0xFF);
  pkt[3] = (uint8_t)(pkt_len & 0xFF); /* total length */
  pkt[8] = 0x40;                      /* TTL */
  pkt[9] = 0x11;                      /* protocol = UDP (17) */
  /* src/dst addresses */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* UDP header */
  size_t uoff = IP_HDR_LEN;
  pkt[uoff + 0] = 0x00; pkt[uoff + 1] = 0x35;  /* src port 53 */
  pkt[uoff + 2] = 0x00; pkt[uoff + 3] = 0x35;  /* dst port 53 */
  {
    uint16_t ulen = (uint16_t)(UDP_HDR_LEN + dns_len);
    pkt[uoff + 4] = (uint8_t)((ulen >> 8) & 0xFF);
    pkt[uoff + 5] = (uint8_t)(ulen & 0xFF);
  }
  /* checksum 0 (ignored) */

  memcpy(pkt + IP_HDR_LEN + UDP_HDR_LEN, dns, dns_len);
  free(dns);

  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* Anchored call: drives the reply-branch of search_valid_dns to the
   * data_len get16 / rsp_addr memcpy. */
  ndpi_protocol proto =
      ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt,
                                    (unsigned short)pkt_len, 0, src, dst);

  /* New route: public entry points no accepted harness drives on this path.
   * ndpi_get_proto_category exercises the category resolver on the detected
   * result; ndpi_detection_giveup forces the guess/fill path over the same
   * parsed flow state. These add region coverage beyond the raw get16 hit. */
  (void)ndpi_get_proto_category(ndpi_info_mod, proto);

  {
    u_int8_t guessed = 0;
    ndpi_protocol gp =
        ndpi_detection_giveup(ndpi_info_mod, ndpi_flow, 1, &guessed);
    (void)gp;
  }

  ndpi_free_flow(ndpi_flow);
  free(pkt);
  return 0;
}
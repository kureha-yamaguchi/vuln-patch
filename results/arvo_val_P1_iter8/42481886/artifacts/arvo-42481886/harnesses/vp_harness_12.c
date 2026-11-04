#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * H8: ndpi_search_bgp  (BGP over TCP)
 *
 * Root cause under study: DNS parsers (and the parallel TCP dissectors reached
 * through check_ndpi_tcp_flow_func) trust an attacker-controlled 16-bit length
 * field and compare/read it against payload_packet_len without bounding the
 * read. ndpi_search_bgp shares that pattern: after a 16-byte all-FF marker it
 * reads payload[18] and get_u_int16_t(payload,16) guarded only by
 * payload_packet_len > 18, and trusts ntohs(len) <= payload_packet_len.
 *
 * Route: build an IPv4 + TCP packet on BGP port 179 whose payload begins with
 * the 16-byte 0xFF BGP marker, then a fuzzer-owned 16-bit length at offset 16
 * and a type byte at offset 18. The input drives the whole
 * ndpi_detection_process_packet -> check_ndpi_tcp_flow_func -> ndpi_search_bgp
 * route BEFORE we fall through to the DNS anchor on subsequent mutations.
 *
 * This harness additionally exercises public entry points not called by the
 * existing set: ndpi_guess_undetected_protocol-adjacent path via
 * ndpi_get_proto_name (region fn not yet exercised) after processing.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* Minimal IPv4 + TCP header builder. All header fields are fixed except the
 * ones carved from the fuzz input, so the library enters the TCP-payload
 * callback loop deterministically. */

#define IP_HDR_LEN  20
#define TCP_HDR_LEN 20
#define L2_OFF      0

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

  /* We need at least a couple of control bytes to shape the BGP fields. */
  if (size < 4)
    return 0;

  /*
   * Carve the attacker-controlled fields:
   *   ctl0/ctl1 -> the BGP 16-bit length written at payload offset 16
   *   ctl2      -> the BGP type byte written at payload offset 18
   * The rest of the fuzz input becomes additional payload past offset 19, so
   * libFuzzer owns how far the trusted length can reach relative to the real
   * buffer end (the sibling root cause: length trusted vs actual length).
   */
  uint8_t bgp_len_hi = data[0];
  uint8_t bgp_len_lo = data[1];
  uint8_t bgp_type   = data[2];

  const uint8_t *tail = data + 3;
  size_t tail_len = size - 3;

  /* Build the BGP payload: 16 marker bytes (0xFF) + len(2) + type(1) + tail. */
  size_t payload_len = 16 + 2 + 1 + tail_len;
  size_t pkt_len = IP_HDR_LEN + TCP_HDR_LEN + payload_len;

  /* Cap total so one execution stays cheap; payloadlen passed to the lib is
   * u_int16_t so keep well under that. */
  if (pkt_len > 2000) {
    size_t allowed_payload = 2000 - (IP_HDR_LEN + TCP_HDR_LEN);
    if (allowed_payload < 19)
      return 0;
    payload_len = allowed_payload;
    if (payload_len >= 19)
      tail_len = payload_len - 19;
    else
      tail_len = 0;
    pkt_len = IP_HDR_LEN + TCP_HDR_LEN + payload_len;
  }

  uint8_t *pkt = (uint8_t *)malloc(pkt_len);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, pkt_len);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 */
  pkt[1] = 0x00;                 /* DSCP/ECN */
  pkt[2] = (uint8_t)((pkt_len >> 8) & 0xff);  /* total length */
  pkt[3] = (uint8_t)(pkt_len & 0xff);
  pkt[4] = 0x00; pkt[5] = 0x00;  /* id */
  pkt[6] = 0x40; pkt[7] = 0x00;  /* flags/frag (DF) */
  pkt[8] = 0x40;                 /* TTL */
  pkt[9] = 0x06;                 /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;/* checksum (unchecked by nDPI) */
  /* src addr */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst addr */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header ---- */
  uint8_t *tcp = pkt + IP_HDR_LEN;
  /* source port 179 (BGP) */
  tcp[0] = 0x00; tcp[1] = 179;
  /* dest port 179 (BGP) */
  tcp[2] = 0x00; tcp[3] = 179;
  /* seq */
  tcp[4] = 0x00; tcp[5] = 0x00; tcp[6] = 0x00; tcp[7] = 0x01;
  /* ack */
  tcp[8] = 0x00; tcp[9] = 0x00; tcp[10] = 0x00; tcp[11] = 0x00;
  /* data offset = 5 (20 bytes), reserved 0 */
  tcp[12] = 0x50;
  /* flags: PSH+ACK */
  tcp[13] = 0x18;
  /* window */
  tcp[14] = 0xff; tcp[15] = 0xff;
  /* checksum */
  tcp[16] = 0x00; tcp[17] = 0x00;
  /* urgent ptr */
  tcp[18] = 0x00; tcp[19] = 0x00;

  /* ---- BGP payload ---- */
  uint8_t *pl = pkt + IP_HDR_LEN + TCP_HDR_LEN;
  size_t written_marker = (payload_len < 16) ? payload_len : 16;
  memset(pl, 0xff, written_marker);  /* BGP marker: all 0xFF */

  if (payload_len > 16) pl[16] = bgp_len_hi;  /* trusted length hi */
  if (payload_len > 17) pl[17] = bgp_len_lo;  /* trusted length lo */
  if (payload_len > 18) pl[18] = bgp_type;    /* message type (< 5 to match) */

  if (payload_len > 19) {
    size_t copy = payload_len - 19;
    if (copy > tail_len) copy = tail_len;
    if (copy > 0)
      memcpy(pl + 19, tail, copy);
  }

  /* ---- Drive the detection pipeline ---- */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_protocol p = ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                                  (unsigned short)pkt_len,
                                                  0, src, dst);

  /* New-route call: resolve the detected protocol names via a public API not
   * used by the existing harness set. This exercises ndpi_get_proto_name. */
  if (p.app_protocol != NDPI_PROTOCOL_UNKNOWN) {
    volatile char *n = ndpi_get_proto_name(ndpi_info_mod, p.app_protocol);
    (void)n;
  }
  if (p.master_protocol != NDPI_PROTOCOL_UNKNOWN) {
    volatile char *n = ndpi_get_proto_name(ndpi_info_mod, p.master_protocol);
    (void)n;
  }

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
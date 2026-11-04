#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/* Minimal IPv4 + TCP header sizes */
#define IP_HLEN 20
#define TCP_HLEN 20

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /*
   * Carve the controlling fields from the fuzz bytes:
   *   byte 0      : BGP payload length selector (19..23 window, drives the
   *                 >18 vs 24-byte-read mismatch in ndpi_search_bgp)
   *   byte 1      : port-select flag (source==179 vs dest==179)
   *   byte 2      : value of payload[18] (must be < 5 to reach the deep read)
   *   remaining   : raw BGP payload bytes spliced after the 16-byte marker
   *
   * We hand libFuzzer the whole range on the length / marker / payload[18]
   * fields so it can hit the exactly-19-bytes over-read.
   */
  if (size < 4)
    return 0;

  uint8_t len_sel     = data[0];
  uint8_t port_sel    = data[1];
  uint8_t marker_byte = data[2];
  const uint8_t *rest = data + 3;
  size_t rest_len     = size - 3;

  /* BGP payload length: bias toward the dangerous 19..23 window but let the
   * fuzzer escape it. 0..31 keeps packets small and fast. */
  unsigned bgp_len = (len_sel & 0x1f);
  if (bgp_len < 1) bgp_len = 1;

  /* Full packet = IP + TCP + BGP payload */
  unsigned pkt_len = IP_HLEN + TCP_HLEN + bgp_len;
  if (pkt_len > 1500)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(pkt_len);
  if (!pkt)
    return 0;
  memset(pkt, 0, pkt_len);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 */
  pkt[1] = 0x00;                 /* TOS */
  pkt[2] = (uint8_t)((pkt_len >> 8) & 0xff);  /* total length hi */
  pkt[3] = (uint8_t)(pkt_len & 0xff);         /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;  /* id */
  pkt[6] = 0x00; pkt[7] = 0x00;  /* flags/frag */
  pkt[8] = 0x40;                 /* TTL */
  pkt[9] = 0x06;                 /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00; /* checksum (ignored) */
  /* src ip */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst ip */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header ---- (offset 20) */
  uint8_t *tcp = pkt + IP_HLEN;
  /* BGP port is 179 (0x00B3). Put it on source or dest depending on flag. */
  if (port_sel & 1) {
    /* source port = 179 */
    tcp[0] = 0x00; tcp[1] = 0xB3;
    tcp[2] = 0x30; tcp[3] = 0x39; /* dest 12345 */
  } else {
    /* dest port = 179 */
    tcp[0] = 0x30; tcp[1] = 0x39; /* source 12345 */
    tcp[2] = 0x00; tcp[3] = 0xB3;
  }
  /* seq */
  tcp[4] = 0; tcp[5] = 0; tcp[6] = 0; tcp[7] = 1;
  /* ack */
  tcp[8] = 0; tcp[9] = 0; tcp[10] = 0; tcp[11] = 0;
  /* data offset = 5 (<<4), flags = PSH|ACK */
  tcp[12] = 0x50;
  tcp[13] = 0x18;
  /* window */
  tcp[14] = 0xff; tcp[15] = 0xff;
  /* checksum / urg (ignored) */
  tcp[16] = 0; tcp[17] = 0; tcp[18] = 0; tcp[19] = 0;

  /* ---- BGP payload ---- (offset 40) */
  uint8_t *bp = pkt + IP_HLEN + TCP_HLEN;

  /* The 16-byte BGP marker is all-0xFF; this is what ndpi_search_bgp checks
   * via get_u_int64_t at offsets 0 and 8. Emit as many marker bytes as fit. */
  for (unsigned i = 0; i < bgp_len && i < 16; i++)
    bp[i] = 0xFF;

  /* Offset 16..17 : BGP message length (get_u_int16_t). Let the fuzzer drive
   * it via the first two "rest" bytes if present, otherwise splice marker. */
  if (bgp_len > 16) {
    bp[16] = (rest_len > 0) ? rest[0] : 0x00;
  }
  if (bgp_len > 17) {
    bp[17] = (rest_len > 1) ? rest[1] : (uint8_t)bgp_len;
  }

  /* Offset 18 : BGP message type, checked `< 5`. Drive it to steer whether
   * we pass that guard and reach the deeper reads. */
  if (bgp_len > 18) {
    bp[18] = marker_byte;  /* fuzzer-controlled; keep full range */
  }

  /* Any further payload bytes come straight from the fuzz input. */
  for (unsigned i = 19; i < bgp_len; i++) {
    size_t ri = (size_t)(i - 19) + 2;
    bp[i] = (ri < rest_len) ? rest[ri] : 0x20;
  }

  /* Fresh flow per input */
  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!ndpi_flow) {
    free(pkt);
    return 0;
  }
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* MAIN ROUTE: same bytes-to-API mapping as the reference harness, but the
   * container is a BGP/TCP packet so the parallel dissector ndpi_search_bgp
   * is reached via check_ndpi_tcp_flow_func's callback table. */
  ndpi_protocol proto =
    ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt, pkt_len,
                                  0, src, dst);

  /*
   * NEW ROUTE / distinct work: drive the SAME parsed flow state through the
   * giveup path, which re-runs guessing logic the reference harness does not
   * reach after processing, and probe the guessed protocol id. This exercises
   * ndpi_detection_giveup + ndpi_get_proto_name on a BGP-shaped flow.
   */
  u_int8_t was_guessed = 0;
  ndpi_protocol giveup =
    ndpi_detection_giveup(ndpi_info_mod, ndpi_flow, 1, &was_guessed);

  /*
   * ORACLE: a BGP detection must be internally consistent. If the dissector
   * claimed BGP, the message type byte (payload[18]) must have satisfied its
   * own `< 5` precondition; any other claim means the dissector matched on a
   * payload it should have rejected (symptom of a trusted-offset read before
   * the bounds hold). Only assert when the field is actually present so we do
   * not report on packets the library legitimately short-circuited.
   */
  if (proto.app_protocol == NDPI_PROTOCOL_BGP ||
      giveup.app_protocol == NDPI_PROTOCOL_BGP) {
    if (bgp_len <= 18) {
      fprintf(stderr,
              "[oracle:bgp-shortpayload] BGP detected but payload length %u "
              "<= 18, type byte never present\n", bgp_len);
      abort();
    }
    if (bp[18] >= 5) {
      fprintf(stderr,
              "[oracle:bgp-badtype] BGP detected with message type byte %u "
              ">= 5, violating dissector precondition\n", (unsigned)bp[18]);
      abort();
    }
  }

  /* Touch the returned proto name through the public API to force the
   * downstream lookup path with a possibly-garbage protocol id. */
  if (giveup.app_protocol != NDPI_PROTOCOL_UNKNOWN)
    (void)ndpi_get_proto_name(ndpi_info_mod, giveup.app_protocol);

  ndpi_free_flow(ndpi_flow);
  free(pkt);
  return 0;
}
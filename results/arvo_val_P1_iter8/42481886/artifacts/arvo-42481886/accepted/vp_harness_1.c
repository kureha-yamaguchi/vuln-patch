#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * H2: get16 via the UDP DNS query path (payload_offset = 0).
 *
 * The PoC was shaped for a TCP/53 DNS query (payload_offset = 2). This harness
 * builds a UDP/53 container instead so search_valid_dns() runs with
 * payload_offset = 0, exercising a slightly different bounds arithmetic before
 * the same unchecked get16() read. The fuzzer owns the DNS header fields and the
 * question-section bytes, so it can drive the name terminator right up to the
 * end of the payload and overrun get16() by 2 bytes.
 *
 * We keep the reference harness's bytes-to-API mapping: a raw IP packet is
 * passed to ndpi_detection_process_packet as (buffer, len). Here we synthesise
 * the fixed scaffold (IPv4 + UDP + DNS header) in-harness and splice the fuzz
 * bytes into the fields that matter, so the fuzzer starts inside the UDP/DNS
 * dialect.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* IPv4(20) + UDP(8) + DNS header(12) = 40 bytes of fixed framing. */
#define IPV4_HLEN  20
#define UDP_HLEN   8
#define DNS_HLEN   12
#define FRAMING    (IPV4_HLEN + UDP_HLEN + DNS_HLEN)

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

  /*
   * Carve fields from the fuzz input:
   *   byte 0..1 : DNS flags       (fuzzer owns; 0x0000 picks the query branch)
   *   byte 2..3 : num_queries     (fuzzer owns; must be 1..NDPI_MAX_DNS_REQUESTS)
   *   byte 4..5 : num_answers     (fuzzer owns; 0 required for the good-query gate)
   *   byte 6..7 : authority_rrs   (fuzzer owns; 0 required too)
   *   byte 8..  : question section (label bytes + terminating 0x00 as last byte)
   *
   * We leave these UNCLAMPED so the fuzzer can explore both the valid-query
   * gate and the rejection paths; the interesting crash only fires when the
   * gate is passed and the name runs to the end of the payload.
   */
  if (size < 8)
    return 0;

  /* The DNS "question" bytes the fuzzer controls (after the 8 carved header
   * fields we reuse for the DNS header fields). */
  size_t qlen = size - 8;

  /* Total UDP payload length = DNS header + question bytes. */
  size_t dns_total = DNS_HLEN + qlen;
  if (dns_total < DNS_HLEN + 1)
    dns_total = DNS_HLEN + 1; /* ensure at least one question byte */

  size_t pkt_len = IPV4_HLEN + UDP_HLEN + dns_total;
  if (pkt_len > 0xFFFF)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(pkt_len);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, pkt_len);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                 /* DSCP/ECN */
  pkt[2] = (uint8_t)((pkt_len >> 8) & 0xFF); /* total length hi */
  pkt[3] = (uint8_t)(pkt_len & 0xFF);        /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;  /* id */
  pkt[6] = 0x00; pkt[7] = 0x00;  /* flags/frag */
  pkt[8] = 0x40;                 /* TTL */
  pkt[9] = 0x11;                 /* protocol = UDP (17) */
  pkt[10] = 0x00; pkt[11] = 0x00;/* checksum (ignored) */
  /* src ip */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst ip */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- UDP header (offset 20) ---- */
  size_t u = IPV4_HLEN;
  size_t udp_len = UDP_HLEN + dns_total;
  pkt[u + 0] = 0x00; pkt[u + 1] = 0x35;  /* source port 53 -> gates ndpi_search_dns */
  pkt[u + 2] = 0x00; pkt[u + 3] = 0x35;  /* dest port 53 */
  pkt[u + 4] = (uint8_t)((udp_len >> 8) & 0xFF);
  pkt[u + 5] = (uint8_t)(udp_len & 0xFF);
  pkt[u + 6] = 0x00; pkt[u + 7] = 0x00;  /* checksum (ignored) */

  /* ---- DNS header (offset 28) ---- */
  size_t d = IPV4_HLEN + UDP_HLEN;
  /* transaction id: not meaningful, reuse 2 fuzz bytes anyway */
  pkt[d + 0] = data[0] ^ data[1];
  pkt[d + 1] = data[2];
  /* flags (fuzzer-controlled): byte0..1 */
  pkt[d + 2] = data[0];
  pkt[d + 3] = data[1];
  /* num_queries (fuzzer-controlled): byte2..3 */
  pkt[d + 4] = data[2];
  pkt[d + 5] = data[3];
  /* num_answers (fuzzer-controlled): byte4..5 */
  pkt[d + 6] = data[4];
  pkt[d + 7] = data[5];
  /* authority_rrs (fuzzer-controlled): byte6..7 */
  pkt[d + 8] = data[6];
  pkt[d + 9] = data[7];
  /* additional_rrs: 0 */
  pkt[d + 10] = 0x00;
  pkt[d + 11] = 0x00;

  /* ---- DNS question section (offset 40) ---- */
  size_t q = IPV4_HLEN + UDP_HLEN + DNS_HLEN;
  if (qlen > 0) {
    memcpy(pkt + q, data + 8, qlen);
  } else {
    /* Guarantee at least one byte so the name scan has something to walk;
       make it the terminating '\0' as the very last payload byte -> the
       classic get16-past-end shape. */
    pkt[q] = 0x00;
  }

  /* ---- drive the real public API, exactly like the reference harness ---- */
  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt,
                                (unsigned short)pkt_len, 0, src, dst);

  /*
   * Re-entrant exploration: DNS queries set flow->check_extra_packets and
   * install search_dns_again. Feeding the same packet a second time drives the
   * extra-packet path (ndpi_process_extra_packet -> search_dns_again ->
   * ndpi_search_dns) through the identical unchecked get16 site, reaching it
   * along a route the single-shot PoC never exercised.
   */
  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt,
                                (unsigned short)pkt_len, 1, src, dst);

  ndpi_free_flow(ndpi_flow);
  free(pkt);
  return 0;
}
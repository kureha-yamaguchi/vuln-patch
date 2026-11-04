#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * H3: LLMNR (UDP dest port 5355) DNS query path into search_valid_dns/get16.
 *
 * Route differences from the recorded PoC and from accepted harnesses:
 *   - We build an IPv4+UDP container (protocol 17, payload_offset 0) with
 *     dest port 5355 instead of TCP source port 53. This drives
 *     ndpi_search_dns down the d_port==5355 branch, so get16 is reached
 *     through the LLMNR port rather than 53 -- a fix that special-cased
 *     port 53 would miss this.
 *   - After the anchored ndpi_detection_process_packet() call we also drive
 *     ndpi_detection_giveup() and ndpi_process_extra_packet() -- region
 *     functions no accepted harness calls -- re-exercising the parsed DNS
 *     flow state (search_dns_again / extra-packet path). On the FIXED build
 *     (where the overflow is gone) the whole harness runs and the fuzzer can
 *     explore those routes.
 *
 * The fuzzer owns the DNS name terminator position (where the first 0x00
 * byte lands after the 12-byte DNS header), the DNS flags, and the query
 * count -- the fields that control whether get16 over-reads. We do NOT
 * clamp those to safe values; we splice fuzz bytes directly into them.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

#define IPV4_HLEN 20
#define UDP_HLEN  8
#define DNS_HLEN  12
#define HDR_TOTAL (IPV4_HLEN + UDP_HLEN)

static void put16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)(v & 0xff);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /* We need room for IP + UDP + at least the DNS header plus some payload. */
  if (size < DNS_HLEN + 1)
    return 0;

  /* The DNS/LLMNR message body is taken directly from the fuzz input.
     Carve a few control fields from the leading bytes but leave them wide
     open to libFuzzer mutation (no clamping to "safe" values). */

  /* dns_body_len = everything the fuzzer gives us for the DNS message. */
  size_t dns_body_len = size;
  size_t total = HDR_TOTAL + dns_body_len;

  if (total > 0xffff)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (!pkt)
    return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header (20 bytes) ---- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 */
  pkt[1] = 0x00;                 /* TOS */
  put16(&pkt[2], (uint16_t)total); /* total length */
  pkt[4] = 0x00; pkt[5] = 0x00; /* id */
  pkt[6] = 0x00; pkt[7] = 0x00; /* flags/frag */
  pkt[8] = 0x40;                 /* TTL */
  pkt[9] = 17;                   /* protocol = UDP */
  pkt[10] = 0x00; pkt[11] = 0x00; /* checksum (ignored) */
  /* src addr */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst addr (LLMNR multicast-ish; value does not matter for parsing) */
  pkt[16] = 224; pkt[17] = 0; pkt[18] = 0; pkt[19] = 252;

  /* ---- UDP header (8 bytes) ---- */
  /* source port: let the fuzzer drive it (could become 53 / 5355 too) */
  put16(&pkt[20], (uint16_t)((data[0] << 8) | data[1]));
  /* dest port: LLMNR 5355 -- the H3 route */
  put16(&pkt[22], 5355);
  put16(&pkt[24], (uint16_t)(UDP_HLEN + dns_body_len)); /* udp length */
  put16(&pkt[26], 0x0000);                               /* checksum */

  /* ---- DNS/LLMNR message body: fuzzer-owned ----
     Copy the whole fuzz input as the DNS message so the fuzzer controls the
     12-byte DNS header (flags, counts) and the name-terminator position. */
  memcpy(&pkt[HDR_TOTAL], data, dns_body_len);

  /* Steer the DNS header toward the query branch that reaches get16, while
     still letting mutation escape it: force flags toward 0x0000 (QUERY) and
     num_queries=1, num_answers=0, authority=0 for the first exec of a fresh
     seed, but only when the carved selector byte asks for it. This keeps the
     recorded-PoC byte->field mapping meaningful without hard-coding bytes. */
  if ((data[0] & 0x01) == 0 && dns_body_len >= DNS_HLEN) {
    uint8_t *dns = &pkt[HDR_TOTAL];
    /* flags = 0x0000 QUERY */
    dns[2] = 0x00; dns[3] = 0x00;
    /* num_queries = 1 */
    dns[4] = 0x00; dns[5] = 0x01;
    /* num_answers = 0, authority_rrs = 0 */
    dns[6] = 0x00; dns[7] = 0x00;
    dns[8] = 0x00; dns[9] = 0x00;
    /* additional_rrs left as-is */
  }

  /* ---- Flow 1: the anchored route into ndpi_search_dns / get16 ---- */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!flow) {
    free(pkt);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt, (unsigned short)total,
                                0, src, dst);

  /* New route work (runs fully only on the fixed build):
     drive the same parsed flow through the extra-packet / giveup paths that
     no accepted harness exercises. For a DNS query, ndpi_search_dns sets
     check_extra_packets=1 and extra_packets_func=search_dns_again, so a
     second process call feeds ndpi_process_extra_packet -> search_dns_again
     -> ndpi_search_dns again with the same bytes. */
  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt, (unsigned short)total,
                                1, src, dst);

  /* ndpi_detection_giveup forces the final verdict path over the parsed
     flow state -- a region entry point not touched by the existing set. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
  }

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
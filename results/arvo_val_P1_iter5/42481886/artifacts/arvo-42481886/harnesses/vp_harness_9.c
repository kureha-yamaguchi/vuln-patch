#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/* IPv4 + UDP header sizes */
#define IP_HLEN 20
#define UDP_HLEN 8
#define HDR (IP_HLEN + UDP_HLEN)

static void init_once(void) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }
}

/*
 * Build a UDP/53 DNS *response* so search_valid_dns enters the reply branch.
 * payload_offset is 0 for UDP, so the DNS header sits at the start of the
 * UDP payload. We fix:
 *   flags        = 0x8000  (response)
 *   num_queries  = 1
 *   num_answers  = 1       (answer loop runs -> get16(rsp_type))
 * and let the fuzzer own the answer-section bytes and the exact total length,
 * so x can be advanced near the end of the buffer before get16 reads rsp_type.
 *
 * The DNS header layout (ndpi_dns_packet_header, 12 bytes, big endian wire):
 *   tr_id(2) flags(2) num_queries(2) num_answers(2) authority(2) additional(2)
 */
static int build_dns_udp_response(uint8_t *pkt, size_t cap,
                                  const uint8_t *body, size_t body_len) {
  if (cap < HDR + 12) return -1;
  size_t total = HDR + 12 + body_len;
  if (total > cap) return -1;

  memset(pkt, 0, HDR);

  /* IPv4 header */
  pkt[0] = 0x45;                 /* version 4, IHL 5 */
  pkt[1] = 0x00;
  pkt[2] = (uint8_t)((total >> 8) & 0xff);
  pkt[3] = (uint8_t)(total & 0xff);
  /* id, flags, frag */
  pkt[8] = 0x40;                 /* TTL */
  pkt[9] = 17;                   /* protocol = UDP */
  /* checksum left 0 */
  /* src ip */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst ip */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* UDP header */
  size_t udp_len = total - IP_HLEN;
  /* source port 53 so (s_port == 53) selects DNS dissector */
  pkt[20] = 0x00; pkt[21] = 53;        /* source = 53 */
  pkt[22] = 0x30; pkt[23] = 0x39;      /* dest = 12345 (arbitrary) */
  pkt[24] = (uint8_t)((udp_len >> 8) & 0xff);
  pkt[25] = (uint8_t)(udp_len & 0xff);
  pkt[26] = 0; pkt[27] = 0;            /* udp checksum */

  /* DNS header at offset HDR */
  uint8_t *d = pkt + HDR;
  d[0] = 0x12; d[1] = 0x34;            /* tr_id */
  d[2] = 0x80; d[3] = 0x00;            /* flags = 0x8000 response */
  d[4] = 0x00; d[5] = 0x01;            /* num_queries = 1 */
  d[6] = 0x00; d[7] = 0x01;            /* num_answers = 1 */
  d[8] = 0x00; d[9] = 0x00;            /* authority_rrs = 0 */
  d[10] = 0x00; d[11] = 0x00;          /* additional_rrs = 0 */

  /* Answer/query body straight from the fuzzer */
  if (body_len)
    memcpy(d + 12, body, body_len);

  return (int)total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if (ndpi_info_mod == NULL) return 0;

  /*
   * Layout of fuzz input:
   *   byte[0]       : control byte -- lets the fuzzer flip num_answers count
   *                   and authority/additional so the reply-branch loop bounds
   *                   are driven by untrusted values (same root cause).
   *   byte[1]       : overrides num_answers (loop bound for answer section)
   *   byte[2..]     : DNS response body (query name + truncated answer records)
   *
   * We keep the magic header/flags fixed (response container) and splice the
   * fuzzer bytes into the body + a couple of header count fields, so libFuzzer
   * starts inside the reply dialect. The recorded PoC (a TCP DNS query) is
   * still a valid seed: its bytes flow into the body and mutate from there.
   */
  if (size < 3) return 0;

  uint8_t ctrl = data[0];
  uint8_t ans  = data[1];
  const uint8_t *body = data + 2;
  size_t body_len = size - 2;

  /* Clamp only the physical buffer, never the semantic count fields. */
  uint8_t pkt[2048];
  if (body_len > sizeof(pkt) - HDR - 12)
    body_len = sizeof(pkt) - HDR - 12;

  int plen = build_dns_udp_response(pkt, sizeof(pkt), body, body_len);
  if (plen < 0) return 0;

  /* Give the fuzzer control over num_answers (and optionally the aux RR
     counts) so the reply-branch loop / x-advance is driven by packet data. */
  uint8_t *d = pkt + HDR;
  d[6] = 0x00;
  d[7] = ans;                          /* num_answers low byte, fuzzer owned */
  if (ctrl & 0x01) { d[8] = 0x00; d[9] = (uint8_t)(ctrl >> 4); } /* authority_rrs */
  if (ctrl & 0x02) { d[10] = 0x00; d[11] = (uint8_t)(ctrl & 0x0f); } /* additional_rrs */

  /* ---- Run 1: anchored call into the DNS reply branch (reaches get16). ---- */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_protocol r1 =
      ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                    (unsigned short)plen, 0, src, dst);

  /* NEW ROUTE: query a guessed protocol id through an uncovered public API.
     is_udp_guessable_protocol() is in the region but not yet exercised by
     any accepted harness; feed it the flow's guessed id derived from this
     same input so it runs real work on the fuzzed state. */
  u_int16_t guessed = flow->guessed_protocol_id;
  (void)is_udp_guessable_protocol(guessed);
  (void)is_udp_guessable_protocol(r1.app_protocol);
  (void)is_udp_guessable_protocol(r1.master_protocol);

  ndpi_free_flow(flow);

  /* ---- Run 2: metamorphic determinism oracle. ----
     The same packet through a fresh flow must yield the same app_protocol
     and master_protocol. A correct dissector is a pure function of the
     packet bytes + fresh flow state; divergence signals state leakage or a
     read past the buffer whose contents differ run-to-run (which is exactly
     what the get16 overflow at the reply branch would produce). */
  struct ndpi_flow_struct *flow2 = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow2 == NULL) return 0;
  memset(flow2, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_protocol r2 =
      ndpi_detection_process_packet(ndpi_info_mod, flow2, pkt,
                                    (unsigned short)plen, 0, src, dst);

  if (r1.app_protocol != r2.app_protocol ||
      r1.master_protocol != r2.master_protocol) {
    fprintf(stderr,
            "[oracle:dns_reply_determinism] identical packet gave "
            "{app=%u,master=%u} then {app=%u,master=%u}\n",
            (unsigned)r1.app_protocol, (unsigned)r1.master_protocol,
            (unsigned)r2.app_protocol, (unsigned)r2.master_protocol);
    abort();
  }

  ndpi_free_flow(flow2);

  return 0;
}
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* Build an IPv4 + UDP header in front of a DNS payload so the fuzzer starts
   inside the DNS dialect (UDP, dport 53 => payload_offset 0, is_query path),
   then let mutation drive the label-length bytes that feed the host_server_name
   extraction loop in ndpi_search_dns (H4). */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /* We need at least a DNS header (12 bytes) worth of fuzz material to make a
     meaningful query body. */
  if (size < 14)
    return 0;

  const size_t ip_len = 20;
  const size_t udp_len = 8;
  const size_t hdr_len = ip_len + udp_len;

  /* DNS body is the full fuzz buffer: this preserves the reference harness's
     byte-to-API mapping for the DNS message portion (the PoC body is spliced
     straight into the DNS payload with no re-encoding). */
  size_t dns_len = size;

  size_t pkt_len = hdr_len + dns_len;
  if (pkt_len > 0xFFFF)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(pkt_len);
  if (!pkt)
    return 0;
  memset(pkt, 0, hdr_len);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 */
  pkt[1] = 0x00;                 /* tos */
  pkt[2] = (uint8_t)((pkt_len >> 8) & 0xFF);
  pkt[3] = (uint8_t)(pkt_len & 0xFF);
  /* id, flags, frag = 0 */
  pkt[8] = 0x40;                 /* ttl */
  pkt[9] = 0x11;                 /* protocol = UDP (17) */
  /* checksum left 0 (nDPI does not verify) */
  pkt[12] = 1; pkt[13] = 1; pkt[14] = 1; pkt[15] = 1;   /* src ip */
  pkt[16] = 2; pkt[17] = 2; pkt[18] = 2; pkt[19] = 2;   /* dst ip */

  /* ---- UDP header ---- */
  /* source port: let the fuzzer influence it a little via first body byte,
     but keep it in a plausible range; dest port fixed to 53 so DNS matches. */
  uint16_t sport = 0x8000 | (uint16_t)data[0];
  pkt[20] = (uint8_t)(sport >> 8);
  pkt[21] = (uint8_t)(sport & 0xFF);
  pkt[22] = 0x00; pkt[23] = 0x35;        /* dest port 53 */
  {
    uint16_t ul = (uint16_t)(udp_len + dns_len);
    pkt[24] = (uint8_t)(ul >> 8);
    pkt[25] = (uint8_t)(ul & 0xFF);
  }
  pkt[26] = 0x00; pkt[27] = 0x00;        /* udp checksum (ignored) */

  /* ---- DNS message body ---- */
  /* Copy the fuzz bytes verbatim as the DNS payload (anchor: same bytes,
     same offset the UDP path uses, payload_offset=0). */
  memcpy(pkt + hdr_len, data, dns_len);

  /* Force the DNS header into a valid QUERY shape so search_valid_dns accepts
     it and control reaches the host_server_name extraction loop (H4):
       flags   = 0x0000  (standard query)
       qdcount = 0x0001  (num_queries = 1)
       ancount = authority = additional = 0
     while leaving the transaction id and everything AFTER the 12-byte header
     (the label-length bytes the fuzzer owns) untouched. */
  uint8_t *dns = pkt + hdr_len;
  if (dns_len >= 12) {
    /* dns[0..1] tr_id : leave as fuzzed */
    dns[2] = 0x00; dns[3] = 0x00;   /* flags: QUERY */
    dns[4] = 0x00; dns[5] = 0x01;   /* num_queries = 1 */
    dns[6] = 0x00; dns[7] = 0x00;   /* num_answers = 0 */
    dns[8] = 0x00; dns[9] = 0x00;   /* authority_rrs = 0 */
    dns[10] = 0x00; dns[11] = 0x00; /* additional_rrs = 0 */
    /* dns[12..] : attacker-controlled label-length / label bytes -> H4 loop */
  }

  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!ndpi_flow) {
    free(pkt);
    return 0;
  }
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow,
                                pkt, (unsigned short)pkt_len, 0, src, dst);

  /* ---- Metamorphic / invariant oracle on the host-name extraction (H4) ----
     ndpi_search_dns fills flow->host_server_name from attacker label bytes and
     always writes a terminating '\0' at index j (j <= sizeof-1). A correct
     implementation must leave the buffer NUL-terminated within bounds, and the
     C string length it produced must match the position of that terminator.
     If the terminator is missing or strlen runs past the buffer, the
     extraction loop overran its bound. */
  {
    size_t cap = sizeof(ndpi_flow->host_server_name);
    size_t i;
    int terminated = 0;
    for (i = 0; i < cap; i++) {
      if (ndpi_flow->host_server_name[i] == '\0') { terminated = 1; break; }
    }
    if (!terminated) {
      fprintf(stderr,
              "[oracle:dns-hostname-unterminated] host_server_name not "
              "NUL-terminated within %zu bytes\n", cap);
      abort();
    }
  }

  /* ---- New route: drive the parsed flow through a public API that no
     accepted harness in this set calls, so the fixed build exercises a
     distinct path from the extracted DNS state. ndpi_guess_undetected_protocol
     re-walks guessing logic over the same flow/ports (ndpi_guess_protocol_id,
     ndpi_get_guessed_protocol_id region). */
  {
    u_int16_t guessed =
        ndpi_guess_undetected_protocol(ndpi_info_mod, ndpi_flow,
                                       IPPROTO_UDP,
                                       (u_int16_t)(sport),
                                       (u_int16_t)53,
                                       1 /* saddr */, 2 /* daddr */);
    (void)guessed;
  }

  ndpi_free_flow(ndpi_flow);
  free(pkt);
  return 0;
}
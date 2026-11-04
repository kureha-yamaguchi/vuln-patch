#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* Minimal IPv4 + UDP header builder. We own the L3/L4 bytes and splice
 * fuzz-controlled data into the DNS answer so the library takes the
 * search_valid_dns() response branch and reaches the data_len get16 /
 * rsp_addr memcpy site (H3). */

static void put16(uint8_t *p, uint16_t v) { v = htons(v); memcpy(p, &v, 2); }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /* Need some bytes to carve the answer fields from. */
  if (size < 8)
    return 0;

  /* Fuzz-controlled fields for the H3 answer record (NOT clamped). */
  uint16_t fz_qname_len = data[0];        /* query name blob length */
  uint16_t fz_rsp_type  = (uint16_t)((data[1] << 8) | data[2]); /* rsp_type */
  uint16_t fz_data_len  = (uint16_t)((data[3] << 8) | data[4]); /* data_len */
  uint8_t  fz_namebyte  = data[5];        /* answer-name first byte (name scan) */
  /* remaining bytes become record/rdata tail */
  const uint8_t *tail = data + 6;
  size_t tail_len = size - 6;

  /* Cap the query name so we always leave room for an answer; but let the
   * ANSWER data_len itself be fully fuzzer-owned so the memcpy / get16 can
   * run past the buffer. */
  if (fz_qname_len > 32) fz_qname_len = 32;

  /* ---- Build DNS message (UDP payload) ----
   * header(12) | query name blob + 0x00 + qtype(2)+qclass(2)
   *            | answer: name scan bytes + 0x00 | type(2) class(2) ttl(4) rdlen(2) rdata...
   * We emit flags=0x8000 (response), num_queries=1, num_answers=1 so the
   * reply branch with num_answers>0 is taken.
   */
  uint8_t dns[512];
  size_t d = 0;

  /* DNS header */
  put16(dns + d, 0x1234); d += 2;  /* tr_id */
  put16(dns + d, 0x8000); d += 2;  /* flags: RESPONSE */
  put16(dns + d, 1);      d += 2;  /* num_queries */
  put16(dns + d, 1);      d += 2;  /* num_answers */
  put16(dns + d, 0);      d += 2;  /* authority_rrs */
  put16(dns + d, 0);      d += 2;  /* additional_rrs */

  /* Query section: a name blob then terminator, qtype, qclass.
   * search_valid_dns's reply branch does x++ then scans to the first '\0'. */
  for (uint16_t i = 0; i < fz_qname_len && d < sizeof(dns) - 8; i++)
    dns[d++] = (uint8_t)('a' + (i & 0x0f));
  dns[d++] = 0x00;                 /* name terminator */
  put16(dns + d, 0x0001); d += 2;  /* qtype A */
  put16(dns + d, 0x0001); d += 2;  /* qclass IN */
  /* NOTE: the reply branch does x += 4 after the name, not 4 fields; that's
   * part of the buggy offset math we are probing. */

  /* Answer section. First a short name scan byte driven by the fuzzer:
   * search_valid_dns skips the answer name via getNameLength. We give it a
   * single label-ish byte then a terminator-ish byte so x advances, then the
   * fuzzer-owned type/class/ttl/rdlen are read by get16 near the buffer end. */
  if (d < sizeof(dns) - 16) {
    dns[d++] = fz_namebyte;        /* answer name byte (controls getNameLength) */
    dns[d++] = 0x00;               /* possible terminator */
    put16(dns + d, fz_rsp_type); d += 2;  /* rsp_type (get16 target) */
    put16(dns + d, 0x0001);      d += 2;  /* class */
    put16(dns + d, 0);           d += 2;  /* ttl hi */
    put16(dns + d, 0);           d += 2;  /* ttl lo */
    put16(dns + d, fz_data_len); d += 2;  /* data_len (get16 target, H3) */
    /* rdata: copy fuzz tail; deliberately may be SHORTER than fz_data_len so
     * the (x + data_len) <= len guard and the subsequent memcpy are exercised
     * against the real payload length. */
    for (size_t i = 0; i < tail_len && d < sizeof(dns); i++)
      dns[d++] = tail[i];
  }

  size_t dns_len = d;

  /* ---- Wrap in IPv4 + UDP ---- */
  size_t ip_hl = 20, udp_hl = 8;
  size_t total = ip_hl + udp_hl + dns_len;
  if (total > 0xffff) return 0;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (!pkt) return 0;
  memset(pkt, 0, total);

  /* IPv4 header */
  pkt[0] = 0x45;                               /* version 4, IHL 5 */
  pkt[1] = 0x00;                               /* tos */
  pkt[2] = (uint8_t)((total >> 8) & 0xff);     /* total length hi */
  pkt[3] = (uint8_t)(total & 0xff);            /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;                /* id */
  pkt[6] = 0x00; pkt[7] = 0x00;                /* flags/frag */
  pkt[8] = 0x40;                               /* ttl */
  pkt[9] = 0x11;                               /* protocol = UDP(17) */
  pkt[10] = 0x00; pkt[11] = 0x00;              /* checksum (ignored) */
  /* src/dst addrs */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* UDP header: src 53 (so this is a reply from a DNS server) */
  put16(pkt + ip_hl + 0, 53);                  /* src port 53 -> response path */
  put16(pkt + ip_hl + 2, 12345);               /* dst port */
  put16(pkt + ip_hl + 4, (uint16_t)(udp_hl + dns_len)); /* udp length */
  put16(pkt + ip_hl + 6, 0);                   /* udp checksum */

  memcpy(pkt + ip_hl + udp_hl, dns, dns_len);

  /* ---- Drive the real API ---- */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!flow) { free(pkt); return 0; }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, flow,
                                pkt, (unsigned short)total, 0, src, dst);

  /* New route: force a finalisation pass. This exercises ndpi_detection_giveup
   * and drives the flow state the response dissector just mutated through the
   * giveup/guess machinery rather than only the first-packet path. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
  }

  /* Metamorphic oracle: we emitted a RESPONSE header (flags top nibble 0x8).
   * If the library accepted this as DNS, it must not classify it as a query.
   * This is true for any correct implementation of search_valid_dns's
   * flags branch; a fix that merely reshuffles the offset math but mislabels
   * the direction would be caught here. Guard on actual DNS detection so we
   * don't flag inputs the library rejected outright. */
  if ((flow->detected_protocol_stack[0] == NDPI_PROTOCOL_DNS
       || flow->detected_protocol_stack[1] == NDPI_PROTOCOL_DNS)
      && flow->protos.dns.is_query == 1) {
    fprintf(stderr,
            "[oracle:dns-response-mislabelled-as-query] emitted flags=0x8000 "
            "but is_query=1\n");
    abort();
  }

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
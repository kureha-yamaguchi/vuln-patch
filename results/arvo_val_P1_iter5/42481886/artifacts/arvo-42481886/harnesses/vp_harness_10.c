#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* Minimal headers so we can splice a UDP/DNS response container by hand.
   We only emit raw bytes; we never reimplement any library parsing. */

/* IPv4 header = 20 bytes, UDP header = 8 bytes. DNS header = 12 bytes. */
#define IP_HLEN   20
#define UDP_HLEN  8
#define DNS_HLEN  12

static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL) return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }
  if (src == NULL || dst == NULL) return 0;

  /* We need some controlling bytes plus room for a DNS answer body. */
  if (size < 8) return 0;

  /* ---- carve controlling fields from the fuzz input ----
     These are the fields the root-cause statement says are untrusted and
     advance x without re-checking x+2/x+data_len:
       - rsp_type   (fuzzer owns it -> selects A / AAAA / CNAME / other)
       - data_len   (fuzzer owns it -> drives the memcpy length & x advance)
       - the query-name bytes / terminator position
     We give libFuzzer the whole range on rsp_type and data_len. */
  uint16_t rsp_type = rd16(&data[0]);
  uint16_t ans_data_len = rd16(&data[2]);
  /* name body length to splice between the DNS header and the answer RRs */
  uint8_t  name_body_len = data[4];        /* fuzzer owns name length */
  uint8_t  class_hi = data[5];
  uint8_t  class_lo = data[6];
  uint8_t  ttl_byte = data[7];

  /* remaining fuzz bytes become the answer "rdata" region (and tail) */
  const uint8_t *tail = data + 8;
  size_t tail_len = size - 8;

  /* Build the DNS message body:
       [12-byte DNS header]
       [query name: name_body_len bytes then 0x00][qtype 2][qclass 2]
       [answer: name(1 byte=0xc0 compressed-ish or raw) ... type 2, class 2, ttl 4, rdlen 2, rdata...]
     search_valid_dns reply branch does:
        x++ ; skip name until '\0' ; x++ ; x += 4 ;   (query region skip)
        then per answer:
           getNameLength -> x += len
           rsp_type = get16     <-- H2 site
           if (x+12 <= len) { x += 6; data_len = get16; <-- H3 site
                              if (x+data_len <= len) memcpy(rsp_addr, payload+x, data_len) }
     We want to reach the H3 get16 / memcpy. The memcpy is only done for
     A(type1,len4)/AAAA(type0x1c,len16), but the get16 at the data_len site
     is reached for any rsp_type once the name passes getNameLength. The
     fuzzer owns rsp_type and ans_data_len so it can also drive
     x+data_len past the end (the guard is re-checked for memcpy but the
     type/data_len get16 reads themselves can over-read when x lands at the
     boundary from an attacker-chosen getNameLength / name scan). */

  /* Assemble DNS body into a temporary buffer. */
  size_t dns_cap = DNS_HLEN + 4 + (size_t)name_body_len + 1 + 2 + 2 + 8
                   + tail_len + 64;
  uint8_t *dns = (uint8_t *)malloc(dns_cap);
  if (dns == NULL) return 0;
  size_t o = 0;

  /* DNS header (12 bytes) */
  /* tr_id */            dns[o++] = 0x12; dns[o++] = 0x34;
  /* flags = 0x8000 -> RESPONSE */ dns[o++] = 0x80; dns[o++] = 0x00;
  /* num_queries = 1 */  dns[o++] = 0x00; dns[o++] = 0x01;
  /* num_answers = 1 */  dns[o++] = 0x00; dns[o++] = 0x01;
  /* authority_rrs = 0*/ dns[o++] = 0x00; dns[o++] = 0x00;
  /* additional_rrs=0*/  dns[o++] = 0x00; dns[o++] = 0x00;

  /* Query name region: search_valid_dns reply branch does x++ then scans
     for a '\0'. Provide a run of non-zero bytes (name_body_len of them,
     clamped) followed by a 0x00 terminator, then x += 4 for type+class. */
  {
    uint8_t nlen = name_body_len;
    if (nlen > 40) nlen = 40;       /* keep packet small/fast */
    for (uint8_t k = 0; k < nlen; k++) {
      /* use fuzz tail if available, else a constant non-zero label byte */
      uint8_t b = (k < tail_len) ? tail[k] : 0x61;
      if (b == 0x00) b = 0x61;      /* don't terminate early here */
      dns[o++] = b;
    }
    dns[o++] = 0x00;                 /* name terminator */
    /* the reply branch then does x += 4 blindly for qtype+qclass */
    dns[o++] = 0x00; dns[o++] = 0x01; /* qtype  */
    dns[o++] = 0x00; dns[o++] = 0x01; /* qclass */
  }

  /* Answer RR. getNameLength must return non-zero and keep x in range so
     execution advances to the rsp_type get16 and then the data_len get16.
     Use a single-byte compressed pointer form (0xc0 xx) which getNameLength
     typically consumes as a short name. We let the fuzzer influence it via
     name body too, but keep a deterministic minimal name here. */
  dns[o++] = 0xc0; dns[o++] = 0x0c;         /* compressed name pointer */
  /* answer TYPE (fuzzer-owned) */
  dns[o++] = (uint8_t)(rsp_type >> 8); dns[o++] = (uint8_t)(rsp_type & 0xff);
  /* answer CLASS (fuzzer-owned) */
  dns[o++] = class_hi; dns[o++] = class_lo;
  /* TTL 4 bytes */
  dns[o++] = ttl_byte; dns[o++] = ttl_byte; dns[o++] = ttl_byte; dns[o++] = ttl_byte;
  /* RDLENGTH (fuzzer-owned data_len) -> this is the get16 at the H3 site */
  dns[o++] = (uint8_t)(ans_data_len >> 8); dns[o++] = (uint8_t)(ans_data_len & 0xff);
  /* RDATA: splice remaining fuzz bytes; may be shorter than ans_data_len,
     which is exactly how the memcpy / over-read gets driven past the end. */
  for (size_t k = 0; k < tail_len && o < dns_cap; k++)
    dns[o++] = tail[k];

  size_t dns_len = o;

  /* ---- wrap the DNS body in IPv4 + UDP (port 53 both ways) ---- */
  size_t pkt_len = IP_HLEN + UDP_HLEN + dns_len;
  if (pkt_len > 1600) { free(dns); return 0; } /* keep it small/fast */

  uint8_t *pkt = (uint8_t *)malloc(pkt_len);
  if (pkt == NULL) { free(dns); return 0; }
  memset(pkt, 0, IP_HLEN + UDP_HLEN);

  /* IPv4 header */
  pkt[0] = 0x45;                 /* version 4, IHL 5 */
  pkt[1] = 0x00;                 /* DSCP/ECN */
  pkt[2] = (uint8_t)(pkt_len >> 8);
  pkt[3] = (uint8_t)(pkt_len & 0xff);
  pkt[4] = 0x00; pkt[5] = 0x01;  /* id */
  pkt[6] = 0x00; pkt[7] = 0x00;  /* flags/frag */
  pkt[8] = 0x40;                 /* ttl */
  pkt[9] = 0x11;                 /* protocol = UDP (17) */
  pkt[10] = 0x00; pkt[11] = 0x00;/* checksum (ignored) */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;  /* src ip */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;  /* dst ip */

  /* UDP header: source=53, dest=53 so DNS dissector engages */
  size_t u = IP_HLEN;
  pkt[u+0] = 0x00; pkt[u+1] = 0x35;  /* src port 53 */
  pkt[u+2] = 0x00; pkt[u+3] = 0x35;  /* dst port 53 */
  {
    uint16_t ulen = (uint16_t)(UDP_HLEN + dns_len);
    pkt[u+4] = (uint8_t)(ulen >> 8); pkt[u+5] = (uint8_t)(ulen & 0xff);
  }
  pkt[u+6] = 0x00; pkt[u+7] = 0x00;  /* udp checksum ignored */

  /* DNS payload */
  memcpy(pkt + IP_HLEN + UDP_HLEN, dns, dns_len);

  /* ---- drive the fresh flow through the real public API ---- */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) { free(dns); free(pkt); return 0; }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_protocol p = ndpi_detection_process_packet(ndpi_info_mod, flow,
                                                  pkt, (unsigned short)pkt_len,
                                                  0, src, dst);

  /* New route: force the give-up / category path (not exercised on this
     response-branch input by prior harnesses) to walk more of the region. */
  {
    u_int8_t guessed = 0;
    ndpi_protocol g = ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);

    /* Oracle: the rsp_type the dissector recorded for this A/AAAA answer
       must match the TYPE bytes we placed, when the library accepted the
       answer (reply, is_query == 0). If it diverges the parser read the
       type field from the wrong offset -- a sibling of the length-confusion
       root cause that need not crash. */
    if (flow->protos.dns.is_query == 0 &&
        (p.app_protocol == NDPI_PROTOCOL_DNS ||
         p.master_protocol == NDPI_PROTOCOL_DNS ||
         g.app_protocol == NDPI_PROTOCOL_DNS ||
         g.master_protocol == NDPI_PROTOCOL_DNS)) {
      uint16_t recorded = flow->protos.dns.rsp_type;
      /* Only flag genuine divergence for the A/AAAA records whose memcpy
         path we aimed at, where the type is unambiguously consumed. */
      if ((rsp_type == 0x0001 || rsp_type == 0x001c) &&
          recorded != 0 && recorded != rsp_type) {
        fprintf(stderr,
                "[oracle:dns_rsp_type] placed type=0x%04x but library recorded 0x%04x\n",
                (unsigned)rsp_type, (unsigned)recorded);
        abort();
      }
    }
  }

  ndpi_free_flow(flow);
  free(dns);
  free(pkt);
  return 0;
}
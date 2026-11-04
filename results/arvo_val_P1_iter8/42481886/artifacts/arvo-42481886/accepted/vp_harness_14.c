#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/* IPv4 + TCP header sizes we emit ourselves */
#define IP_HLEN   20
#define TCP_HLEN  20

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /* We need enough fuzz bytes to form a DNS-response-carrying TCP/IP packet.
     The DNS payload the library sees for TCP has payload_offset=2 (2-byte
     length prefix). We want the answer-name to end within 1-2 bytes of the
     packet end so search_valid_dns()'s reply branch calls get16() for
     rsp_type past the buffer -- H1. */
  if (size < 8)
    return 0;

  /* Carve a few control knobs from the leading fuzz bytes; the fuzzer owns
     the full range of these so it can push the name end right up against the
     packet boundary and vary num_answers/authority/additional. */
  uint8_t  use_udp     = data[0] & 1;           /* UDP vs TCP path */
  uint16_t dns_flags   = 0x8000;                /* RESPONSE (QR=1) */
  /* let the fuzzer tweak the low opcode/rcode nibble while keeping QR set */
  dns_flags |= (uint16_t)(data[1] & 0x0F);
  uint16_t num_q       = 1;                      /* must be >0 and <=MAX */
  uint16_t num_an      = (uint16_t)((data[2] & 0x03) ? (data[2] & 0x03) : 1);
  uint16_t num_ns      = (uint16_t)(data[3] & 0x01);
  uint16_t num_ar      = (uint16_t)(data[4] & 0x01);

  /* The rest of the fuzz bytes become the DNS message body after the 12-byte
     DNS header: the question/answer names + records. By letting the fuzzer
     own this blob and the overall length, it can place the terminating 0x00
     (or the name run) so it reaches the last/next-to-last byte. */
  const uint8_t *body = data + 5;
  size_t body_len = size - 5;

  /* Build the full L3/L4 packet in a heap buffer so ASAN sizes it exactly;
     this is what makes the 2-byte over-read at the tail detectable. */
  size_t l4_offset = IP_HLEN + (use_udp ? 8 : TCP_HLEN);

  /* DNS header (12 bytes) + body */
  size_t dns_len = 12 + body_len;
  size_t total   = l4_offset + dns_len;
  if (total < 20 || total > 1600)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (!pkt)
    return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                                 /* version 4, IHL 5 */
  pkt[1] = 0x00;
  pkt[2] = (uint8_t)(total >> 8);                /* total length */
  pkt[3] = (uint8_t)(total & 0xFF);
  pkt[4] = pkt[5] = 0;                           /* id */
  pkt[6] = pkt[7] = 0;                           /* flags/frag */
  pkt[8] = 64;                                   /* ttl */
  pkt[9] = use_udp ? 17 : 6;                     /* protocol */
  pkt[10] = pkt[11] = 0;                         /* checksum (ignored) */
  /* src/dst addresses */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- L4 header ---- */
  if (use_udp) {
    /* UDP: sport=53 so the DNS dissector triggers (payload_offset=0) */
    pkt[20] = 0x00; pkt[21] = 0x35;              /* sport 53 */
    pkt[22] = 0x00; pkt[23] = 0x35;              /* dport 53 */
    uint16_t ulen = (uint16_t)(8 + dns_len);
    pkt[24] = (uint8_t)(ulen >> 8);
    pkt[25] = (uint8_t)(ulen & 0xFF);
    pkt[26] = pkt[27] = 0;                       /* checksum */
  } else {
    /* TCP: sport=53 (payload_offset=2). Data offset = 5 (20 bytes). */
    pkt[20] = 0x00; pkt[21] = 0x35;              /* sport 53 */
    pkt[22] = 0x00; pkt[23] = 0x35;              /* dport 53 */
    /* seq / ack */
    pkt[24] = pkt[25] = pkt[26] = pkt[27] = 0;
    pkt[28] = pkt[29] = pkt[30] = pkt[31] = 0;
    pkt[32] = 0x50;                              /* data offset 5<<4 */
    pkt[33] = 0x18;                              /* PSH|ACK */
    pkt[34] = 0xFF; pkt[35] = 0xFF;              /* window */
    pkt[36] = pkt[37] = 0;                       /* checksum */
    pkt[38] = pkt[39] = 0;                       /* urg ptr */
  }

  /* ---- DNS message ----
     For TCP, the DNS dissector uses payload_offset=2, i.e. it treats the
     first 2 bytes of TCP payload as a length prefix; those are our first two
     body bytes. For both L4 types we write a fixed 12-byte DNS header after
     any such prefix region so the RESPONSE validity gate is passed, then we
     splice the fuzz body in for the records. */
  uint8_t *dns = pkt + l4_offset;

  if (!use_udp) {
    /* 2-byte TCP-DNS length prefix region consumed by payload_offset=2 */
    dns[0] = (uint8_t)((dns_len - 2) >> 8);
    dns[1] = (uint8_t)((dns_len - 2) & 0xFF);
  }

  size_t hoff = use_udp ? 0 : 2;                 /* where DNS header starts */
  if (l4_offset + hoff + 12 > total) {           /* need room for header */
    free(pkt);
    return 0;
  }

  uint8_t *dh = dns + hoff;
  dh[0] = 0x12; dh[1] = 0x34;                     /* tr_id */
  dh[2] = (uint8_t)(dns_flags >> 8);             /* flags hi (QR set) */
  dh[3] = (uint8_t)(dns_flags & 0xFF);           /* flags lo */
  dh[4] = (uint8_t)(num_q  >> 8); dh[5] = (uint8_t)(num_q  & 0xFF);
  dh[6] = (uint8_t)(num_an >> 8); dh[7] = (uint8_t)(num_an & 0xFF);
  dh[8] = (uint8_t)(num_ns >> 8); dh[9] = (uint8_t)(num_ns & 0xFF);
  dh[10] = (uint8_t)(num_ar >> 8); dh[11] = (uint8_t)(num_ar & 0xFF);

  /* Fill everything after the DNS header with the remaining fuzz bytes so
     the answer-name walk (and the subsequent get16 for rsp_type) runs over
     attacker-controlled bytes whose 0x00 / label layout the fuzzer owns. */
  {
    size_t after = l4_offset + hoff + 12;
    size_t avail = total - after;
    /* body was already consumed partly for the length prefix region on TCP;
       copy whatever is left of the fuzz body into the records area */
    size_t src_off = use_udp ? 0 : 0; /* body already starts at records-ish */
    size_t n = avail;
    if (n > body_len - (src_off))
      n = (body_len > src_off) ? (body_len - src_off) : 0;
    if (n)
      memcpy(pkt + after, body + src_off, n);
  }

  /* ---- Drive the real API: this is the anchored call that reaches
     search_valid_dns()'s reply branch -> getNameLength -> get16(rsp_type).  */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!flow) { free(pkt); return 0; }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_protocol p = ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                                  (unsigned short)total, 0,
                                                  src, dst);

  /* ---- NEW ROUTE: pull protocol names through ndpi_get_proto_name(), a
     region function no accepted harness calls. This drives the detection
     result (which for a DNS response is set by the reply branch we just
     exercised) through a different public code path. */
  {
    char *n1 = ndpi_get_proto_name(ndpi_info_mod, p.app_protocol);
    char *n2 = ndpi_get_proto_name(ndpi_info_mod, p.master_protocol);
    /* Oracle: ndpi_get_proto_name must never return NULL for an id the
       library itself produced; a NULL here means the detected id is out of
       the proto table's range -- a consistency break any correct build
       should not exhibit. */
    if (p.app_protocol != NDPI_PROTOCOL_UNKNOWN && n1 == NULL) {
      fprintf(stderr, "[oracle:proto_name] app_protocol %u has no name\n",
              (unsigned)p.app_protocol);
      abort();
    }
    if (p.master_protocol != NDPI_PROTOCOL_UNKNOWN && n2 == NULL) {
      fprintf(stderr, "[oracle:proto_name] master_protocol %u has no name\n",
              (unsigned)p.master_protocol);
      abort();
    }
  }

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
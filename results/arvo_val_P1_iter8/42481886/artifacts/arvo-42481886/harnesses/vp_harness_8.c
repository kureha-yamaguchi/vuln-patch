#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * H5: getNameLength path (DNS response with answer records).
 *
 * Route: build an IPv4 + TCP packet whose TCP payload is a DNS RESPONSE
 * (QR=1, flags 0x8000), with num_queries=1 and num_answers=1. The answer
 * section name is crafted from the fuzz bytes (label lengths) so that
 * getNameLength() computes a data_len that advances x to within a byte or
 * two of the end before search_valid_dns() calls get16() unchecked for the
 * rsp_type field.
 *
 * Divergence from the reference harness: after processing the crafted
 * response packet once (anchoring the DNS reply branch / getNameLength
 * route), we drive the SAME flow a second time through
 * ndpi_detection_process_packet to exercise the extra-packet / re-entrant
 * path (search_dns_again), and additionally call ndpi_detection_giveup on
 * the flow — a public entry point the single-packet reference harness never
 * reaches for this crafted input.
 *
 * The fuzzer owns the DNS header counts, flags, the answer-name label bytes
 * and the overall length, so it can slide the name terminus against the
 * packet tail freely.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* Minimal IPv4 + TCP header builder. Returns total packet length, or 0. */
static size_t build_tcp_dns_packet(uint8_t *pkt, size_t pktcap,
                                   const uint8_t *dns, size_t dns_len) {
  const size_t ip_hl = 20;
  const size_t tcp_hl = 20;
  size_t total = ip_hl + tcp_hl + dns_len;

  if (total > pktcap) return 0;
  if (total > 0xffff) return 0;

  memset(pkt, 0, total);

  /* --- IPv4 header --- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                 /* DSCP/ECN */
  pkt[2] = (uint8_t)((total >> 8) & 0xff); /* total length hi */
  pkt[3] = (uint8_t)(total & 0xff);        /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;  /* identification */
  pkt[6] = 0x00; pkt[7] = 0x00;  /* flags / frag offset */
  pkt[8] = 0x40;                 /* TTL */
  pkt[9] = 0x06;                 /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;/* header checksum (unchecked) */
  /* src addr */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst addr */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* --- TCP header --- */
  uint8_t *tcp = pkt + ip_hl;
  /* source port = 53 (so DNS dissector gates in: s_port == 53) */
  tcp[0] = 0x00; tcp[1] = 0x35;
  /* dest port = arbitrary */
  tcp[2] = 0xc0; tcp[3] = 0x00;
  /* seq */
  tcp[4] = 0; tcp[5] = 0; tcp[6] = 0; tcp[7] = 1;
  /* ack */
  tcp[8] = 0; tcp[9] = 0; tcp[10] = 0; tcp[11] = 0;
  /* data offset = 5 (20 bytes) << 4 */
  tcp[12] = 0x50;
  tcp[13] = 0x18;                /* flags: PSH+ACK */
  tcp[14] = 0xff; tcp[15] = 0xff;/* window */
  tcp[16] = 0x00; tcp[17] = 0x00;/* checksum (unchecked) */
  tcp[18] = 0x00; tcp[19] = 0x00;/* urgent */

  /* --- DNS payload --- */
  memcpy(pkt + ip_hl + tcp_hl, dns, dns_len);

  return total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL) return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
    if (src == NULL || dst == NULL) return 0;
  }

  /*
   * Carve a DNS RESPONSE from the fuzz bytes.
   *
   * We need at least the 12-byte DNS header worth of control fields plus a
   * few label bytes. The first 2 fuzz bytes become the DNS flags (so the
   * fuzzer can flip between query 0x0000 and response 0x8000), the next
   * bytes become the record counts, and the remainder becomes the raw
   * question+answer region whose label lengths the fuzzer owns.
   */
  if (size < 16) return 0;

  /* The DNS message body: build a 12-byte header then splice fuzz tail. */
  size_t tail_len = size - 8;          /* bytes available for name/records */
  size_t dns_len = 12 + tail_len;
  if (dns_len < 13) return 0;
  if (dns_len > 1400) dns_len = 1400;  /* keep it fast */

  uint8_t *dns = (uint8_t *)malloc(dns_len);
  if (dns == NULL) return 0;

  /* transaction id: fuzz-controlled */
  dns[0] = data[0];
  dns[1] = data[1];

  /* flags: force response branch by default (QR=1) but let the fuzzer
     perturb the low bits; take the top byte from fuzz so query/response
     can still flip. We bias toward 0x8000 to anchor the reply path. */
  dns[2] = (uint8_t)(0x80 | (data[2] & 0x0f)); /* QR=1 + fuzz opcode-ish */
  dns[3] = data[3];                            /* low flags: rcode etc. */

  /* num_queries = 1 (needed to pass the reply validity gate) */
  dns[4] = 0x00; dns[5] = 0x01;

  /* num_answers: fuzz-controlled low byte, clamped small so the answer
     loop is entered (>0) and within NDPI_MAX_DNS_REQUESTS range. */
  {
    uint8_t an = (uint8_t)((data[4] % 8) + 1); /* 1..8 answers */
    dns[6] = 0x00; dns[7] = an;
  }

  /* authority_rrs / additional_rrs: fuzz-controlled low bytes */
  dns[8] = 0x00; dns[9] = (uint8_t)(data[5] & 0x07);
  dns[10] = 0x00; dns[11] = (uint8_t)(data[6] & 0x07);

  /* Remainder: the question name + answer section. The fuzzer owns these
     label-length and data bytes, so getNameLength walks whatever label
     chain the mutation produces and the subsequent get16 reads land
     wherever the name terminus falls relative to dns_len. */
  if (tail_len > 0) {
    size_t copyn = dns_len - 12;
    for (size_t i = 0; i < copyn; i++) {
      dns[12 + i] = data[8 + (i % (size - 8))];
    }
  }

  /* Wrap in IPv4+TCP so payload_offset=2 and port 53 gates ndpi_search_dns. */
  uint8_t pkt[2048];
  size_t pktlen = build_tcp_dns_packet(pkt, sizeof(pkt), dns, dns_len);
  free(dns);
  if (pktlen == 0) return 0;

  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow == NULL) return 0;
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* First pass: drives the DNS reply branch -> getNameLength -> get16. */
  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt,
                                (unsigned short)pktlen, 0, src, dst);

  /* Second pass on the SAME flow: if the first packet set
     check_extra_packets (query path) or left detection state, this
     re-enters via the extra-packet / search_dns_again route, which the
     single-packet reference harness never exercises. We mutate the DNS
     flags low byte slightly so the second packet can take the other branch
     (query vs response) and still re-walk the same unchecked name/get16
     arithmetic. */
  {
    uint8_t *dns2 = (uint8_t *)malloc(dns_len);
    if (dns2 != NULL) {
      /* rebuild an equivalent body with flags toggled QR bit */
      memcpy(dns2, pkt + 20 + 20, dns_len <= (pktlen - 40) ? dns_len : (pktlen - 40));
      /* toggle QR bit to flip query/response for the re-entrant visit */
      dns2[2] ^= 0x80;

      uint8_t pkt2[2048];
      size_t pkt2len = build_tcp_dns_packet(pkt2, sizeof(pkt2), dns2,
                                            (dns_len <= (pktlen - 40)) ? dns_len : (pktlen - 40));
      free(dns2);
      if (pkt2len != 0) {
        ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt2,
                                      (unsigned short)pkt2len, 1, src, dst);
      }
    }
  }

  /* New public entry point not called by the reference harness for this
     crafted flow: force the dissector to finalise its verdict, which walks
     the guessed-protocol / category machinery in the same region. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, ndpi_flow, 1, &guessed);
  }

  ndpi_free_flow(ndpi_flow);
  return 0;
}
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

/*
 * H3: LLMNR (port 5355) query over UDP reaching search_valid_dns -> get16.
 *
 * Route differs from the recorded PoC (DNS-over-TCP, port 53): here we build
 * an IPv4+UDP container with dest port 5355 so the DNS dissector is selected
 * via the d_port==5355 branch rather than the port-53 branch. payload_offset
 * is 0 for UDP, so the DNS header sits right at the start of the UDP payload.
 *
 * The fuzzer owns the DNS question bytes, in particular where the first 0x00
 * name terminator lands relative to the packet end — that is what makes get16
 * over-read past the heap-allocated packet copy.
 *
 * NEW ROUTE: after the anchored process_packet call drives search_valid_dns,
 * we additionally call ndpi_detection_giveup (not in this harness's prior
 * route for the UDP/LLMNR dialect) to exercise the giveup path on the same
 * parsed flow state on the fixed build where the crash is gone.
 */

#define IP_HLEN   20
#define UDP_HLEN  8
#define DNS_HLEN  12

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

  /* We need at least a few DNS-question bytes to vary the terminator position.
     Keep per-input work small; cap the size so we stay fast. */
  if (size < 4) return 0;
  if (size > 1400) size = 1400;

  /* The fuzz bytes after an optional small prefix become the DNS payload
     (header + question). Give the fuzzer the whole range for the question
     content so it can place the 0x00 terminator at / near the end. */
  size_t dns_len = size;               /* all fuzz bytes go into the DNS region */
  size_t total = IP_HLEN + UDP_HLEN + dns_len;
  if (total > 0xffff) return 0;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (pkt == NULL) return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header (20 bytes, no options) ---- */
  pkt[0]  = 0x45;                        /* version 4, IHL 5 */
  pkt[1]  = 0x00;                        /* DSCP/ECN */
  pkt[2]  = (uint8_t)((total >> 8) & 0xff);  /* total length hi */
  pkt[3]  = (uint8_t)(total & 0xff);         /* total length lo */
  pkt[4]  = 0x00; pkt[5] = 0x00;        /* id */
  pkt[6]  = 0x00; pkt[7] = 0x00;        /* flags/frag */
  pkt[8]  = 0x40;                        /* TTL */
  pkt[9]  = 17;                          /* protocol = UDP */
  pkt[10] = 0x00; pkt[11] = 0x00;       /* header checksum (unused) */
  /* src ip */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst ip */
  pkt[16] = 224; pkt[17] = 0; pkt[18] = 0; pkt[19] = 252; /* LLMNR mcast */

  /* ---- UDP header (8 bytes) ---- */
  uint16_t sport = 50000;
  uint16_t dport = 5355;                 /* LLMNR */
  uint16_t ulen  = (uint16_t)(UDP_HLEN + dns_len);
  pkt[20] = (uint8_t)(sport >> 8); pkt[21] = (uint8_t)(sport & 0xff);
  pkt[22] = (uint8_t)(dport >> 8); pkt[23] = (uint8_t)(dport & 0xff);
  pkt[24] = (uint8_t)(ulen >> 8);  pkt[25] = (uint8_t)(ulen & 0xff);
  pkt[26] = 0x00; pkt[27] = 0x00;        /* checksum */

  /* ---- DNS / LLMNR region ----
     Copy the fuzz bytes verbatim into the DNS region, then overwrite the
     fixed header fields that steer branch selection, leaving the question
     body (name + terminator placement) entirely fuzzer-controlled. */
  uint8_t *dns = pkt + IP_HLEN + UDP_HLEN;
  memcpy(dns, data, dns_len);

  if (dns_len >= DNS_HLEN) {
    /* transaction id: leave fuzzer-controlled (dns[0..1]) */
    /* flags = 0x0000 => QUERY branch (is_query = 1) */
    dns[2] = 0x00; dns[3] = 0x00;
    /* num_queries = 1 */
    dns[4] = 0x00; dns[5] = 0x01;
    /* num_answers = 0 (so the "good query" guard passes) */
    dns[6] = 0x00; dns[7] = 0x00;
    /* authority_rrs = 0 */
    dns[8] = 0x00; dns[9] = 0x00;
    /* additional_rrs: leave fuzzer-controlled (dns[10..11]) */
  }

  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow == NULL) { free(pkt); return 0; }
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* ANCHOR: drive the LLMNR-over-UDP question into search_valid_dns/get16. */
  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt,
                                (unsigned short)total, 0, src, dst);

  /* NEW ROUTE on the same parsed flow: exercise the giveup path, which this
     dialect's accepted harness did not drive for the UDP/LLMNR branch. On the
     fixed build (no crash above) this runs and lets the fuzzer explore it. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, ndpi_flow, 1, &guessed);
  }

  ndpi_free_flow(ndpi_flow);
  free(pkt);
  return 0;
}
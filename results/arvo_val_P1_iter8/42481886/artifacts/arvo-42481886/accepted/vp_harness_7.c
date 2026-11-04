#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src;
static struct ndpi_id_struct *g_dst;

/*
 * Build an IPv4/TCP/DNS packet into out (capacity cap).
 * payload = dns_payload[0..dns_len) placed after IP(20)+TCP(20)=40 bytes.
 * Returns total packet length, or 0 on failure.
 */
static int build_tcp_dns_packet(uint8_t *out, int cap,
                                const uint8_t *dns_payload, int dns_len) {
  const int iphlen = 20;
  const int tcphlen = 20;
  int total = iphlen + tcphlen + dns_len;
  if (dns_len < 0) return 0;
  if (total > cap || total > 0xffff) return 0;

  memset(out, 0, iphlen + tcphlen);

  /* IPv4 header */
  out[0] = 0x45;                 /* version 4, IHL 5 (20 bytes) */
  out[1] = 0x00;                 /* TOS */
  out[2] = (total >> 8) & 0xff;  /* total length */
  out[3] = total & 0xff;
  out[4] = 0x00; out[5] = 0x00;  /* id */
  out[6] = 0x40; out[7] = 0x00;  /* flags/frag (DF) */
  out[8] = 0x40;                 /* TTL */
  out[9] = 0x06;                 /* protocol = TCP */
  out[10] = 0x00; out[11] = 0x00;/* checksum (ignored by ndpi) */
  /* src ip 1.1.1.1 */
  out[12] = 1; out[13] = 1; out[14] = 1; out[15] = 1;
  /* dst ip 2.2.2.2 */
  out[16] = 2; out[17] = 2; out[18] = 2; out[19] = 2;

  /* TCP header at offset 20 */
  uint8_t *tcp = out + iphlen;
  /* source port 12345 */
  tcp[0] = 0x30; tcp[1] = 0x39;
  /* dest port 53 */
  tcp[2] = 0x00; tcp[3] = 0x35;
  /* seq */
  tcp[4] = 0; tcp[5] = 0; tcp[6] = 0; tcp[7] = 1;
  /* ack */
  tcp[8] = 0; tcp[9] = 0; tcp[10] = 0; tcp[11] = 0;
  /* data offset = 5 (20 bytes) in high nibble of byte 12 */
  tcp[12] = 0x50;
  tcp[13] = 0x18;                /* flags PSH+ACK */
  tcp[14] = 0xff; tcp[15] = 0xff;/* window */
  tcp[16] = 0x00; tcp[17] = 0x00;/* checksum */
  tcp[18] = 0x00; tcp[19] = 0x00;/* urgent */

  if (dns_len > 0)
    memcpy(out + iphlen + tcphlen, dns_payload, dns_len);

  return total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL) return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    g_src = ndpi_malloc(SIZEOF_ID_STRUCT);
    g_dst = ndpi_malloc(SIZEOF_ID_STRUCT);
    if (g_src == NULL || g_dst == NULL) return 0;
  }

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  /*
   * PACKET 1: a clean, well-formed TCP DNS query that will NOT overread,
   * so on the vulnerable build the first call survives and arms the
   * extra-packets path:  check_extra_packets=1, extra_packets_func=search_dns_again.
   *
   * search_valid_dns (query branch) sees payload at offset 2 (TCP):
   *   [0..1]  = 2 padding bytes (TCP DNS length prefix region; payload_offset=2)
   *   [2..13] = 12-byte DNS header (tr_id, flags=0x0000 QUERY, num_queries=1,
   *             num_answers=0, authority=0, additional=0)
   *   then one label "a" (0x01 'a'), a 0x00 terminator, then QTYPE(2)+QCLASS(2)
   *   fully present so get16 reads in-bounds -> no crash on packet 1.
   */
  {
    uint8_t dns1[64];
    int p = 0;
    dns1[p++] = 0x00; dns1[p++] = 0x00; /* TCP DNS 2-byte length prefix / payload_offset */
    /* DNS header */
    dns1[p++] = 0x12; dns1[p++] = 0x34; /* tr_id */
    dns1[p++] = 0x00; dns1[p++] = 0x00; /* flags = 0x0000 QUERY */
    dns1[p++] = 0x00; dns1[p++] = 0x01; /* num_queries = 1 */
    dns1[p++] = 0x00; dns1[p++] = 0x00; /* num_answers = 0 */
    dns1[p++] = 0x00; dns1[p++] = 0x00; /* authority_rrs = 0 */
    dns1[p++] = 0x00; dns1[p++] = 0x00; /* additional_rrs = 0 */
    /* question: label "a" then root */
    dns1[p++] = 0x01; dns1[p++] = 'a';
    dns1[p++] = 0x00;                   /* end of name */
    dns1[p++] = 0x00; dns1[p++] = 0x01; /* QTYPE  = A  (fully present) */
    dns1[p++] = 0x00; dns1[p++] = 0x01; /* QCLASS = IN (fully present) */

    uint8_t pkt1[128];
    int plen1 = build_tcp_dns_packet(pkt1, (int)sizeof(pkt1), dns1, p);
    if (plen1 > 0) {
      ndpi_detection_process_packet(ndpi_info_mod, flow, pkt1,
                                    (unsigned short)plen1, 1000,
                                    g_src, g_dst);
    }
  }

  /*
   * PACKET 2: fuzzer-owned DNS payload, wrapped in the SAME TCP/port-53
   * container, delivered through the extra-packet re-entrant path on the
   * SAME flow. If packet 1 armed check_extra_packets, this drives:
   *   ndpi_process_extra_packet -> search_dns_again -> ndpi_search_dns
   *   -> search_valid_dns -> get16
   * A fuzzed name that runs to the buffer end makes get16 overread during
   * the extra-packet pass -- the H4 sibling of the original crash.
   *
   * We carve the DNS payload straight from (data,size): the fuzzer's first
   * seed is the recorded PoC, whose bytes already encode an IPv4/TCP/DNS
   * frame. To keep the PoC's byte-to-API mapping meaningful while still
   * exercising the extra-packet route, we feed the PoC bytes verbatim as
   * the raw packet to the extra-packet entry point (same framing the
   * reference harness would parse), and ALSO craft a truncated-name DNS
   * payload from the tail bytes for deeper mutation.
   */

  if (flow->check_extra_packets) {
    /* Route A: hand the fuzzed bytes directly to the extra-packet entry
     * point, mirroring the reference harness's (data,size)->packet mapping
     * so the recorded PoC frame is parsed by the DNS dissector again, now
     * via search_dns_again. */
    if (size >= 20) {
      ndpi_process_extra_packet(ndpi_info_mod, flow, data,
                                (unsigned short)(size > 0xffff ? 0xffff : size),
                                2000, g_src, g_dst);
    }
  }

  /* Only if the flow is still soliciting extra packets, build a second
   * crafted DNS payload whose name deliberately runs to the very end of
   * the buffer, and drive it through the extra-packet path too. This gives
   * the fuzzer a direct lever on the end-of-buffer condition that get16
   * fails to check, along the re-entrant route. */
  if (flow->check_extra_packets && size >= 1) {
    /* Build a DNS query payload sized so the terminating 0x00 (or the name)
     * sits at/near the buffer end, forcing get16 past the end. */
    int tail = (int)size;
    if (tail > 200) tail = 200;

    uint8_t dns2[256];
    int p = 0;
    dns2[p++] = 0x00; dns2[p++] = 0x00; /* payload_offset padding (TCP) */
    /* DNS header: QUERY, num_queries=1, rest zero -> passes query gate */
    dns2[p++] = (uint8_t)(size & 0xff); dns2[p++] = 0x00; /* tr_id (fuzz-influenced) */
    dns2[p++] = 0x00; dns2[p++] = 0x00; /* flags = QUERY */
    dns2[p++] = 0x00; dns2[p++] = 0x01; /* num_queries = 1 */
    dns2[p++] = 0x00; dns2[p++] = 0x00; /* num_answers = 0 */
    dns2[p++] = 0x00; dns2[p++] = 0x00; /* authority = 0 */
    dns2[p++] = 0x00; dns2[p++] = 0x00; /* additional = 0 */

    /* Fill the name region with fuzz bytes, deliberately omitting the
     * 2-byte QTYPE after the terminator so get16 reads past the end. */
    int namebytes = tail;
    if (namebytes > (int)sizeof(dns2) - p - 1) namebytes = (int)sizeof(dns2) - p - 1;
    for (int i = 0; i < namebytes; i++) {
      uint8_t b = data[i];
      /* avoid an early 0x00 so the name scanner walks to the end; force the
       * last byte to be 0x00 so x is advanced to the end then get16 overreads */
      if (i == namebytes - 1)
        dns2[p++] = 0x00;
      else
        dns2[p++] = (b == 0x00) ? 0x41 : b;
    }
    if (namebytes == 0) {
      dns2[p++] = 0x00; /* ensure a terminator exactly at end */
    }

    uint8_t pkt2[320];
    int plen2 = build_tcp_dns_packet(pkt2, (int)sizeof(pkt2), dns2, p);
    if (plen2 > 0 && flow->check_extra_packets) {
      ndpi_process_extra_packet(ndpi_info_mod, flow, pkt2,
                                (unsigned short)plen2, 3000,
                                g_src, g_dst);
    }
  }

  ndpi_free_flow(flow);
  return 0;
}
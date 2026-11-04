#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/* Build a minimal IPv4 + TCP + DNS packet into buf, return total length. */
static int build_tcp_dns(uint8_t *buf, int cap,
                         const uint8_t *dns, int dns_len) {
  int ihl = 20, tcphl = 20;
  int total = ihl + tcphl + dns_len;
  if (total > cap) return -1;
  memset(buf, 0, total);

  /* IPv4 header */
  buf[0] = 0x45;                 /* version 4, IHL 5 */
  buf[1] = 0x00;                 /* tos */
  buf[2] = (total >> 8) & 0xff;  /* total length */
  buf[3] = total & 0xff;
  buf[8] = 64;                   /* ttl */
  buf[9] = 6;                    /* protocol = TCP */
  /* src/dst ip arbitrary */
  buf[12] = 10; buf[13] = 0; buf[14] = 0; buf[15] = 1;
  buf[16] = 10; buf[17] = 0; buf[18] = 0; buf[19] = 2;

  /* TCP header at offset 20 */
  uint8_t *tcp = buf + ihl;
  /* source port arbitrary, dest port 53 */
  tcp[0] = 0xc0; tcp[1] = 0x00;        /* sport */
  tcp[2] = 0x00; tcp[3] = 53;          /* dport 53 */
  /* seq/ack */
  tcp[8] = 0; tcp[9] = 0; tcp[10] = 0; tcp[11] = 0;
  tcp[12] = (5 << 4);                  /* data offset = 5 (20 bytes) */
  tcp[13] = 0x18;                      /* PSH|ACK */
  tcp[14] = 0xff; tcp[15] = 0xff;      /* window */

  memcpy(buf + ihl + tcphl, dns, dns_len);
  return total;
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

  if (size < 1) return 0;

  /* The fuzzer owns packet 2's DNS payload (carved from data). We keep
     packet 1 as a clean, deterministic DNS query so the extra-packets
     path is armed; then packet 2 re-enters via search_dns_again. */

  /* ---- Packet 1: clean DNS query to arm check_extra_packets ---- */
  /* DNS header (12 bytes): tr_id, flags=0 (query), num_queries=1,
     num_answers=0, authority=0, additional=0; then a tiny valid name. */
  uint8_t dns1[32];
  int d1 = 0;
  dns1[d1++] = 0x12; dns1[d1++] = 0x34;   /* tr_id */
  dns1[d1++] = 0x00; dns1[d1++] = 0x00;   /* flags = query, QR=0 */
  dns1[d1++] = 0x00; dns1[d1++] = 0x01;   /* num_queries = 1 */
  dns1[d1++] = 0x00; dns1[d1++] = 0x00;   /* num_answers = 0 */
  dns1[d1++] = 0x00; dns1[d1++] = 0x00;   /* authority_rrs = 0 */
  dns1[d1++] = 0x00; dns1[d1++] = 0x00;   /* additional_rrs = 0 */
  /* name: label "a" then root, then full QTYPE/QCLASS */
  dns1[d1++] = 0x01; dns1[d1++] = 'a';
  dns1[d1++] = 0x00;                       /* terminating '\0' */
  dns1[d1++] = 0x00; dns1[d1++] = 0x01;    /* QTYPE = A */
  dns1[d1++] = 0x00; dns1[d1++] = 0x01;    /* QCLASS = IN */

  uint8_t pkt[2048];
  int plen = build_tcp_dns(pkt, (int)sizeof(pkt), dns1, d1);
  if (plen < 0) return 0;

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!flow) return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt, (unsigned short)plen,
                                0, src, dst);

  /* Only continue down the extra-packet re-entrant route if packet 1
     armed it. This keeps us strictly inside the DNS region on the
     interesting second pass. */
  if (flow->check_extra_packets) {
    /* ---- Packet 2: fuzzer-controlled DNS payload. We build a DNS
       header that passes search_valid_dns's gate and splice the fuzz
       bytes as the "name" region so the fuzzer can place the first
       '\0' right at (or near) the buffer end -> get16 overread on the
       extra-packet pass via search_dns_again. ---- */

    /* Carve control byte: bit0 selects query vs response branch. */
    uint8_t ctrl = data[0];
    const uint8_t *name = data + 1;
    int name_len = (int)size - 1;
    if (name_len < 0) name_len = 0;
    /* cap the name region to keep packet small/fast */
    if (name_len > 300) name_len = 300;

    uint8_t dns2[512];
    int d2 = 0;
    dns2[d2++] = 0xab; dns2[d2++] = 0xcd;   /* tr_id */

    if (ctrl & 1) {
      /* response branch: QR=1 (0x8000) */
      dns2[d2++] = 0x80; dns2[d2++] = 0x00;   /* flags: response */
      dns2[d2++] = 0x00; dns2[d2++] = 0x01;   /* num_queries = 1 */
      dns2[d2++] = 0x00; dns2[d2++] = 0x01;   /* num_answers = 1 */
      dns2[d2++] = 0x00; dns2[d2++] = 0x00;   /* authority_rrs = 0 */
      dns2[d2++] = 0x00; dns2[d2++] = 0x00;   /* additional_rrs = 0 */
    } else {
      /* query branch: flags=0 */
      dns2[d2++] = 0x00; dns2[d2++] = 0x00;   /* flags: query */
      dns2[d2++] = 0x00; dns2[d2++] = 0x01;   /* num_queries = 1 */
      dns2[d2++] = 0x00; dns2[d2++] = 0x00;   /* num_answers = 0 */
      dns2[d2++] = 0x00; dns2[d2++] = 0x00;   /* authority_rrs = 0 */
      dns2[d2++] = 0x00; dns2[d2++] = 0x00;   /* additional_rrs = 0 */
    }

    /* Append fuzzer bytes directly as the name/answer region. These
       bytes decide where the first 0x00 sits; letting them run right
       up to the buffer end is exactly what violates the "always two
       more bytes after the name" assumption that get16 trusts. */
    int room = (int)sizeof(dns2) - d2;
    if (name_len > room) name_len = room;
    if (name_len > 0) {
      memcpy(dns2 + d2, name, name_len);
      d2 += name_len;
    }

    /* Require the DNS payload to be strictly larger than the header so
       ndpi_search_dns does not bail at the length gate. */
    if (d2 > (int)sizeof(struct ndpi_dns_packet_header)) {
      int plen2 = build_tcp_dns(pkt, (int)sizeof(pkt), dns2, d2);
      if (plen2 > 0) {
        /* Re-entrant extra-packet pass: process_packet sees
           detected_protocol_stack set + check_extra_packets, routing
           into ndpi_process_extra_packet -> search_dns_again ->
           ndpi_search_dns -> search_valid_dns -> get16. */
        ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                      (unsigned short)plen2, 1,
                                      src, dst);
      }
    }
  }

  ndpi_free_flow(flow);
  return 0;
}
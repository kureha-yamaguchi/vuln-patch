#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/* Build a minimal, VALID IPv4/TCP/DNS query packet that arms the
   extra-packet re-entry (flow->check_extra_packets = 1,
   flow->extra_packets_func = search_dns_again).
   IPv4 (20 bytes) + TCP (20 bytes) + DNS header (12 bytes) + name + qtype. */
static size_t build_arm_packet(uint8_t *buf, size_t cap) {
  size_t off = 0;
  /* name: one label "a" then root, then 2-byte qtype, 2-byte qclass */
  const uint8_t dnsbody[] = {
    0x01, 'a', 0x00,   /* QNAME: 1 'a' 0 */
    0x00, 0x01,        /* QTYPE = A */
    0x00, 0x01         /* QCLASS = IN */
  };
  size_t dns_hdr = 12;
  size_t dns_total = dns_hdr + sizeof(dnsbody);
  size_t tcp_len = 20;
  size_t ip_len = 20;
  size_t total = ip_len + tcp_len + dns_total;
  if (total > cap) return 0;

  memset(buf, 0, total);

  /* ---- IPv4 header ---- */
  buf[0] = 0x45;                 /* version 4, IHL 5 */
  buf[1] = 0x00;                 /* TOS */
  buf[2] = (total >> 8) & 0xff;  /* total length */
  buf[3] = total & 0xff;
  buf[4] = 0x00; buf[5] = 0x00;  /* id */
  buf[6] = 0x40; buf[7] = 0x00;  /* flags/frag */
  buf[8] = 0x40;                 /* TTL */
  buf[9] = 0x06;                 /* protocol = TCP */
  buf[10] = 0x00; buf[11] = 0x00;/* checksum (ignored) */
  buf[12] = 10; buf[13] = 0; buf[14] = 0; buf[15] = 1; /* src ip */
  buf[16] = 10; buf[17] = 0; buf[18] = 0; buf[19] = 2; /* dst ip */

  /* ---- TCP header (at off 20) ---- */
  off = ip_len;
  /* source port: use 53 to gate DNS */
  buf[off + 0] = 0x00; buf[off + 1] = 0x35; /* sport = 53 */
  buf[off + 2] = 0x30; buf[off + 3] = 0x39; /* dport = 12345 */
  /* seq */
  buf[off + 4] = 0; buf[off + 5] = 0; buf[off + 6] = 0; buf[off + 7] = 1;
  /* ack */
  buf[off + 8] = 0; buf[off + 9] = 0; buf[off + 10] = 0; buf[off + 11] = 0;
  buf[off + 12] = (5 << 4);      /* data offset = 5 (20 bytes), no options */
  buf[off + 13] = 0x18;          /* flags PSH|ACK */
  buf[off + 14] = 0xff; buf[off + 15] = 0xff; /* window */
  buf[off + 16] = 0; buf[off + 17] = 0;       /* checksum */
  buf[off + 18] = 0; buf[off + 19] = 0;       /* urg ptr */

  /* ---- DNS payload (TCP has 2-byte length prefix handled by payload_offset
     in the dissector; here payload starts right after TCP header) ---- */
  off = ip_len + tcp_len;
  /* DNS uses payload_offset=2 for TCP; so first 2 bytes are the TCP-DNS
     length prefix, then the 12-byte DNS header. We emit the length prefix. */
  buf[off + 0] = (dns_total >> 8) & 0xff;
  buf[off + 1] = dns_total & 0xff;
  off += 2;
  /* DNS header */
  buf[off + 0] = 0x12; buf[off + 1] = 0x34;   /* tr_id */
  buf[off + 2] = 0x00; buf[off + 3] = 0x00;   /* flags = query, standard */
  buf[off + 4] = 0x00; buf[off + 5] = 0x01;   /* num_queries = 1 */
  buf[off + 6] = 0x00; buf[off + 7] = 0x00;   /* num_answers = 0 */
  buf[off + 8] = 0x00; buf[off + 9] = 0x00;   /* authority_rrs = 0 */
  buf[off + 10] = 0x00; buf[off + 11] = 0x00; /* additional_rrs = 0 */
  off += 12;
  memcpy(buf + off, dnsbody, sizeof(dnsbody));
  off += sizeof(dnsbody);

  /* total actually emitted includes 2-byte TCP-DNS prefix */
  return off;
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
  }
  if (src == NULL || dst == NULL) return 0;

  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow == NULL) return 0;
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* ---- PACKET 1: arm the extra-packet re-entry on this flow. ----
     A clean valid DNS query over IPv4/TCP sets detected_protocol_stack[0]
     to DNS and flow->check_extra_packets = 1 with
     flow->extra_packets_func = search_dns_again. */
  {
    uint8_t arm[128];
    size_t armlen = build_arm_packet(arm, sizeof(arm));
    if (armlen >= 20) {
      ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow,
                                    arm, (unsigned short)armlen,
                                    0, src, dst);
    }
  }

  /* ---- PACKET 2: the fuzzer-owned bytes, delivered on the SAME flow. ----
     Because packet 1 armed check_extra_packets, this call enters
     ndpi_process_extra_packet -> search_dns_again -> ndpi_search_dns,
     the re-entrant route the single-packet PoC never exercises.
     Byte-to-API mapping is identical to the reference harness:
     (data, size) passed straight through, no prefix, no re-encoding. */
  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow,
                                data, (unsigned short)size,
                                0, src, dst);

  ndpi_free_flow(ndpi_flow);
  return 0;
}
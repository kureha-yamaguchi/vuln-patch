#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * H7: ndpi_search_ciscovpn sibling.
 *
 * Root cause under study: dissectors reached through the
 * check_ndpi_tcp_flow_func callback table dereference packet->payload[0..N]
 * at fixed offsets with partial or missing length checks. The DNS crash is
 * the unguarded get16 in search_valid_dns; ciscovpn.c reads payload[0..4]
 * with NO payload_packet_len guard at all before comparing up to offset 4.
 *
 * This harness builds a minimal IPv4 + TCP packet whose destination port is
 * one of the CiscoVPN trigger ports (443/80/8008/8009) or 10000, splices the
 * fuzzer's bytes into the short TCP payload, and drives it through the real
 * public API ndpi_detection_process_packet so that the ciscovpn dissector is
 * reached with a payload of 1..4 bytes -- shorter than the fixed offsets it
 * reads.
 *
 * To avoid re-finding unrelated sibling dissectors (e.g. ndpi_search_fix on
 * port 53-adjacent / arbitrary ports) we constrain the destination port to
 * the set that selects the CiscoVPN branch, and keep the payload small so the
 * relevant fixed-offset read is exercised.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* minimal IPv4 header (20 bytes, no options) */
struct ip_hdr {
  uint8_t  ver_ihl;
  uint8_t  tos;
  uint16_t tot_len;
  uint16_t id;
  uint16_t frag_off;
  uint8_t  ttl;
  uint8_t  protocol;
  uint16_t check;
  uint32_t saddr;
  uint32_t daddr;
};

/* minimal TCP header (20 bytes, no options) */
struct tcp_hdr {
  uint16_t source;
  uint16_t dest;
  uint32_t seq;
  uint32_t ack_seq;
  uint8_t  off_rsv;   /* data offset << 4 */
  uint8_t  flags;
  uint16_t window;
  uint16_t check;
  uint16_t urg_ptr;
};

static const uint16_t cisco_ports[] = { 443, 80, 8009, 8008, 10000 };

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

  /* Need at least a couple of control bytes. */
  if (size < 2)
    return 0;

  /*
   * Carve control fields, giving the fuzzer the whole range of the
   * CiscoVPN-relevant knobs:
   *   - data[0] selects the destination trigger port
   *   - data[1] low bits select the payload length (1..4), the exact window
   *     where ciscovpn.c reads past a short payload
   * The remaining bytes become the TCP payload content (payload[0..N]),
   * which the fuzzer owns so it can discover the 0x17 01 00 00 /
   * 0x17 03 03 00 .. signatures the dissector compares against.
   */
  uint8_t ctrl_port = data[0];
  uint8_t ctrl_len  = data[1];

  uint16_t dport = cisco_ports[ctrl_port % (sizeof(cisco_ports)/sizeof(cisco_ports[0]))];
  uint16_t sport = 54321;
  /* For the 10000 branch both source and dest must be 10000. */
  if (dport == 10000)
    sport = 10000;

  /* payload length 1..4 bytes -- shorter than the dissector's fixed reads */
  size_t avail = size - 2;
  size_t paylen = (size_t)(ctrl_len & 0x3) + 1;  /* 1..4 */
  if (paylen > avail)
    paylen = avail;
  if (paylen == 0)
    return 0;

  size_t iphlen  = sizeof(struct ip_hdr);   /* 20 */
  size_t tcphlen = sizeof(struct tcp_hdr);  /* 20 */
  size_t total   = iphlen + tcphlen + paylen;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, total);

  struct ip_hdr *ip = (struct ip_hdr *)pkt;
  ip->ver_ihl  = 0x45;              /* IPv4, IHL=5 (20 bytes) */
  ip->tos      = 0;
  ip->tot_len  = htons((uint16_t)total);
  ip->id       = 0;
  ip->frag_off = 0;
  ip->ttl      = 64;
  ip->protocol = 6;                 /* TCP */
  ip->check    = 0;
  ip->saddr    = htonl(0x0a000001);
  ip->daddr    = htonl(0x0a000002);

  struct tcp_hdr *tcp = (struct tcp_hdr *)(pkt + iphlen);
  tcp->source  = htons(sport);
  tcp->dest    = htons(dport);
  tcp->seq     = 0;
  tcp->ack_seq = 0;
  tcp->off_rsv = (uint8_t)((tcphlen / 4) << 4);  /* data offset = 5 */
  tcp->flags   = 0x18;             /* PSH|ACK */
  tcp->window  = htons(65535);
  tcp->check   = 0;
  tcp->urg_ptr = 0;

  /* Splice fuzzer-owned payload bytes into payload[0..paylen-1]. */
  memcpy(pkt + iphlen + tcphlen, data + 2, paylen);

  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt,
                                (unsigned short)total, 0, src, dst);

  ndpi_free_flow(ndpi_flow);
  free(pkt);
  return 0;
}
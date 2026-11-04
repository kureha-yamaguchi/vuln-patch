#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * H7: ndpi_search_ciscovpn over TCP (ports 443/80/8008/8009/10000)
 *
 * Root cause under test: parallel dissectors reached through the
 * check_ndpi_tcp_flow_func callback table read packet->payload at fixed
 * offsets without properly bounding payload_packet_len. ciscovpn reads
 * payload[0..4] with NO payload_packet_len guard at all — any short or
 * empty TCP payload that reaches the callback over-reads.
 *
 * Route: build an IPv4 + TCP packet in the harness with dest port one of
 * the CiscoVPN ports and a payload of 1-4 bytes (shorter than the 5 the
 * dissector indexes), splice the fuzzer bytes into the port selector and
 * the payload, and feed it to ndpi_detection_process_packet.
 *
 * This diverges from the DNS anchor: we drive the SAME raw-packet byte
 * mapping (data -> ndpi_detection_process_packet) but steer the flow into
 * the ciscovpn callback instead of the dns one, and we also invoke a
 * not-yet-exercised public entry point (ndpi_get_proto_name on the result)
 * — well, that is already covered; instead we call ndpi_detection_giveup
 * is also covered. We additionally drive the flow through a SECOND packet
 * (re-entrant use) to exercise the extra-packet / giveup region freshly.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src = NULL;
static struct ndpi_id_struct *g_dst = NULL;

/* minimal IPv4 + TCP headers, hand-laid so we control every field */
struct ip4_hdr {
  u_int8_t  ver_ihl;      /* 0x45 */
  u_int8_t  tos;
  u_int16_t tot_len;      /* network order */
  u_int16_t id;
  u_int16_t frag_off;
  u_int8_t  ttl;
  u_int8_t  protocol;     /* 6 = TCP */
  u_int16_t check;
  u_int32_t saddr;
  u_int32_t daddr;
};

struct tcp_hdr {
  u_int16_t source;
  u_int16_t dest;
  u_int32_t seq;
  u_int32_t ack_seq;
  u_int8_t  off_res;      /* data offset in high nibble */
  u_int8_t  flags;
  u_int16_t window;
  u_int16_t check;
  u_int16_t urg_ptr;
};

static const u_int16_t cisco_ports[] = { 443, 80, 8008, 8009, 10000 };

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

  /* Need a couple of control bytes plus at least 1 payload byte. */
  if (size < 3) return 0;

  /* Carve control fields from the head of the fuzz input. */
  u_int8_t port_sel  = data[0];
  u_int8_t paylen_sel = data[1];
  /* The remainder are the TCP payload bytes the fuzzer fully owns. */
  const uint8_t *payload_src = data + 2;
  size_t payload_src_len = size - 2;

  /*
   * Deliberately make the payload SHORT (1-4 bytes) so ciscovpn's
   * unguarded payload[0..4] reads can over-run. Let the fuzzer pick the
   * exact length within that window; do not clamp to a "safe" value.
   */
  size_t payload_len = (size_t)(paylen_sel % 5);  /* 0..4 */
  if (payload_len == 0) payload_len = 1;          /* 1..4 */
  if (payload_len > payload_src_len) payload_len = payload_src_len;
  if (payload_len == 0) return 0;

  u_int16_t dport = cisco_ports[port_sel % (sizeof(cisco_ports)/sizeof(cisco_ports[0]))];
  /* For the 10000 branch both source and dest must be 10000; otherwise the
   * other branches only need dest or source among the cisco ports. Give the
   * fuzzer a chance to hit either: derive sport from the selector too. */
  u_int16_t sport = (dport == 10000) ? 10000 : (u_int16_t)(0x1000 + (port_sel & 0x0f));

  size_t ip_hlen  = sizeof(struct ip4_hdr);   /* 20 */
  size_t tcp_hlen = sizeof(struct tcp_hdr);   /* 20 */
  size_t total = ip_hlen + tcp_hlen + payload_len;

  if (total > 0xffff) return 0;

  unsigned char *pkt = (unsigned char *)malloc(total);
  if (!pkt) return 0;
  memset(pkt, 0, total);

  struct ip4_hdr *ip = (struct ip4_hdr *)pkt;
  ip->ver_ihl  = 0x45;                 /* IPv4, IHL=5 (20 bytes) */
  ip->tos      = 0;
  ip->tot_len  = htons((u_int16_t)total);
  ip->id       = 0;
  ip->frag_off = 0;
  ip->ttl      = 64;
  ip->protocol = 6;                    /* TCP */
  ip->check    = 0;
  ip->saddr    = 0x01010101;
  ip->daddr    = 0x02020202;

  struct tcp_hdr *tcp = (struct tcp_hdr *)(pkt + ip_hlen);
  tcp->source  = htons(sport);
  tcp->dest    = htons(dport);
  tcp->seq     = 0;
  tcp->ack_seq = 0;
  tcp->off_res = (u_int8_t)((tcp_hlen / 4) << 4); /* data offset = 5 */
  tcp->flags   = 0x18;               /* PSH|ACK, non-SYN so payload counts */
  tcp->window  = htons(0xffff);
  tcp->check   = 0;
  tcp->urg_ptr = 0;

  /* splice fuzz bytes into the (short) payload */
  memcpy(pkt + ip_hlen + tcp_hlen, payload_src, payload_len);

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!flow) { free(pkt); return 0; }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  /* Primary drive: push the short-payload TCP packet into the engine; this
   * is where check_ndpi_tcp_flow_func dispatches to ndpi_search_ciscovpn,
   * whose unguarded payload[0..4] reads are the target of this harness. */
  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                (unsigned short)total, 0, g_src, g_dst);

  /* Re-entrant / extra-packet drive: run the same bytes a second time so
   * the flow walks the extra-packet path and then giveup, exercising the
   * region freshly on the fixed build. */
  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                (unsigned short)total, 1, g_src, g_dst);

  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
  }

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
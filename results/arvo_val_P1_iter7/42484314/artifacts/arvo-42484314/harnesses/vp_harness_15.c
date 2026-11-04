#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>

/* globals the reader_util / ndpi link expects (mirrors reference harness) */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/*
 * H8: ndpi_search_applejuice_tcp.
 *
 * Route: build a pcap in memory holding a TCP flow. The first packet carries
 * the AppleJuice banner "ajprot\r\n" so ndpi_search_applejuice_tcp runs on a
 * fully-initialised packet. A second packet (short/malformed, length controlled
 * by the fuzzer) follows in the SAME flow, so the dissector may run again on
 * stale flow->packet state.
 *
 * We drive the input straight into ndpi_detection_process_packet (a public
 * entry point that no accepted harness calls) rather than through
 * ndpi_workflow_process_packet, so this is a distinct route into the region.
 *
 * The fuzzer owns the two packet lengths and all TCP payload bytes; nothing is
 * clamped to "safe" values.
 */

static struct ndpi_detection_module_struct *module = NULL;

/* Minimal headers so we don't depend on exact struct layouts from net headers. */
#pragma pack(push, 1)
struct eth_hdr {
  u_int8_t  dst[6];
  u_int8_t  src[6];
  u_int16_t type;
};
struct ip_hdr {
  u_int8_t  ver_ihl;
  u_int8_t  tos;
  u_int16_t tot_len;
  u_int16_t id;
  u_int16_t frag_off;
  u_int8_t  ttl;
  u_int8_t  proto;
  u_int16_t check;
  u_int32_t saddr;
  u_int32_t daddr;
};
struct tcp_hdr {
  u_int16_t sport;
  u_int16_t dport;
  u_int32_t seq;
  u_int32_t ack;
  u_int8_t  off;      /* data offset << 4 */
  u_int8_t  flags;
  u_int16_t win;
  u_int16_t check;
  u_int16_t urg;
};
#pragma pack(pop)

static u_int16_t rd16(const uint8_t *p) { return (u_int16_t)((p[0] << 8) | p[1]); }

/* Build one IPv4/TCP packet (no eth, pcap linktype RAW) into buf. Returns length. */
static unsigned build_tcp_packet(uint8_t *buf, unsigned bufcap,
                                 const uint8_t *payload, unsigned payload_len,
                                 u_int16_t sport, u_int16_t dport,
                                 u_int32_t seq) {
  unsigned iphlen = sizeof(struct ip_hdr);
  unsigned tcphlen = sizeof(struct tcp_hdr);
  unsigned total = iphlen + tcphlen + payload_len;
  if (total > bufcap) {
    if (bufcap < iphlen + tcphlen) return 0;
    payload_len = bufcap - iphlen - tcphlen;
    total = iphlen + tcphlen + payload_len;
  }

  memset(buf, 0, iphlen + tcphlen);

  struct ip_hdr *ip = (struct ip_hdr *)buf;
  ip->ver_ihl = (4 << 4) | (iphlen / 4);
  ip->tot_len = htons((u_int16_t)total);
  ip->ttl = 64;
  ip->proto = 6; /* TCP */
  ip->saddr = htonl(0x0a000001);
  ip->daddr = htonl(0x0a000002);

  struct tcp_hdr *tcp = (struct tcp_hdr *)(buf + iphlen);
  tcp->sport = htons(sport);
  tcp->dport = htons(dport);
  tcp->seq = htonl(seq);
  tcp->ack = 0;
  tcp->off = (tcphlen / 4) << 4;
  tcp->flags = 0x18; /* PSH|ACK */
  tcp->win = htons(65535);

  if (payload_len)
    memcpy(buf + iphlen + tcphlen, payload, payload_len);

  return total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* carve: first 4 bytes control the second packet's payload length + flags;
     the rest is the fuzzer-owned tail payload. */
  if (size < 8) return 0;

  if (module == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    module = ndpi_init_detection_module(ndpi_no_prefs);
    if (module == NULL) return 0;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }

  /* Controlling fields carved explicitly from the fuzz input. */
  u_int16_t p2_payload_len = rd16(data);          /* length of 2nd pkt payload */
  u_int16_t sport = (u_int16_t)(data[2] | 0x4000);
  u_int16_t dport = (u_int16_t)(data[3] | 0x1000);
  const uint8_t *tail = data + 4;
  size_t tail_len = size - 4;

  /* Fresh flow + id structs for this invocation. */
  struct ndpi_flow_struct *flow =
    (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src =
    (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst =
    (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  if (src == NULL || dst == NULL) {
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    ndpi_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  u_int64_t tick = 1;

  /* ---- Packet 1: AppleJuice banner, exact-size buffer so OOB is caught. ---- */
  {
    static const uint8_t banner[] = "ajprot\r\n";
    unsigned plen = sizeof(banner) - 1; /* strip NUL */
    /* Mix some fuzzer bytes after the banner so the dissector sees varied data. */
    unsigned extra = (tail_len > 16) ? 16 : (unsigned)tail_len;
    unsigned pay_total = plen + extra;
    uint8_t *payload = (uint8_t *)malloc(pay_total);
    if (payload) {
      memcpy(payload, banner, plen);
      if (extra) memcpy(payload + plen, tail, extra);

      unsigned pktcap = sizeof(struct ip_hdr) + sizeof(struct tcp_hdr) + pay_total;
      uint8_t *pkt = (uint8_t *)malloc(pktcap);
      if (pkt) {
        unsigned n = build_tcp_packet(pkt, pktcap, payload, pay_total,
                                      sport, dport, 1000);
        if (n) {
          /* exact-size copy to catch overflows */
          uint8_t *checked = (uint8_t *)malloc(n);
          if (checked) {
            memcpy(checked, pkt, n);
            ndpi_detection_process_packet(module, flow, checked,
                                          (u_int16_t)n, tick++, src, dst);
            free(checked);
          }
        }
        free(pkt);
      }
      free(payload);
    }
  }

  /* ---- Packet 2: fuzzer-controlled length/content, same flow. ---- */
  {
    unsigned p2len = p2_payload_len;
    unsigned avail = (unsigned)tail_len;
    if (p2len > avail) p2len = avail;

    unsigned pktcap = sizeof(struct ip_hdr) + sizeof(struct tcp_hdr) + p2len;
    uint8_t *pkt = (uint8_t *)malloc(pktcap ? pktcap : 1);
    if (pkt) {
      unsigned n = build_tcp_packet(pkt, pktcap, tail, p2len,
                                    sport, dport, 1000 + 8);
      if (n) {
        uint8_t *checked = (uint8_t *)malloc(n);
        if (checked) {
          memcpy(checked, pkt, n);
          ndpi_detection_process_packet(module, flow, checked,
                                        (u_int16_t)n, tick++, src, dst);
          free(checked);
        }
      }
      free(pkt);
    }
  }

  /* ---- Packet 3: short (< 20) malformed tail to exercise the extra-packet
         path where ndpi_init_packet_header may be skipped while a dissector
         still reads stale flow->packet state. ---- */
  {
    unsigned shortlen = (unsigned)((data[4] % 24)); /* may be < 20 */
    if (shortlen > tail_len) shortlen = (unsigned)tail_len;
    uint8_t *checked = (uint8_t *)malloc(shortlen ? shortlen : 1);
    if (checked) {
      if (shortlen) memcpy(checked, tail, shortlen);
      ndpi_detection_process_packet(module, flow, checked,
                                    (u_int16_t)shortlen, tick++, src, dst);
      free(checked);
    }
  }

  /* Give the detector a chance to finalise (exercises detection_giveup path). */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(module, flow, 1, &guessed);
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_free(flow);
  return 0;
}
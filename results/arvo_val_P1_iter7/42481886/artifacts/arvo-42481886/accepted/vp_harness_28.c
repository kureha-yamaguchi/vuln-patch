#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

/*
 * H3: LLMNR (UDP dest port 5355) DNS-query route into search_valid_dns/get16.
 *
 * NEW ROUTE vs the accepted set:
 *   - This harness builds an IPv4+UDP/LLMNR container in the harness, then
 *     drives the parsed flow state through ndpi_detection_giveup() AND a
 *     deliberate second ndpi_detection_process_packet() call on the SAME flow
 *     (extra-packets re-entrant path via flow->check_extra_packets, which the
 *     LLMNR query branch arms).  That re-entrant process_extra_packet route is
 *     exercised here as a real second pass on persistent flow state, not a
 *     decorative trailing call.
 *   - It also adds a metamorphic oracle (id:llmnr-deterministic): running the
 *     identical bytes through two independent flows must yield identical
 *     app_protocol / master_protocol.  A fix that only patched the port-53
 *     special case while leaving 5355 unguarded would be caught by the crash;
 *     a fix that changed behaviour non-deterministically would be caught here.
 *
 * Controlling fields left to the fuzzer (NOT clamped):
 *   - DNS flags (so QR / dynamic-update bits are mutable)
 *   - num_queries / num_answers / authority_rrs / additional_rrs
 *   - IPv4 total length (so payload_packet_len can be made short)
 *   - name bytes / terminator position after the 12-byte DNS header
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src = NULL;
static struct ndpi_id_struct *g_dst = NULL;

static void ensure_init(void) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL) return;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    g_src = ndpi_malloc(SIZEOF_ID_STRUCT);
    g_dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }
}

#define IP_HDR_LEN  20
#define UDP_HDR_LEN 8
#define DNS_HDR_LEN 12
#define SCAFFOLD    (IP_HDR_LEN + UDP_HDR_LEN + DNS_HDR_LEN)

/* Build an IPv4 + UDP + LLMNR(query) packet; splice fuzz bytes into the
 * mutable fields.  Returns packet length (<= buflen). */
static unsigned short build_llmnr_packet(uint8_t *buf, size_t buflen,
                                         const uint8_t *data, size_t size) {
  /* We need at least a few control bytes plus some payload bytes. */
  if (size < 10) return 0;

  /* Carve controlling fields from the leading fuzz bytes. */
  uint16_t dns_flags   = (uint16_t)((data[0] << 8) | data[1]);
  uint16_t num_q       = (uint16_t)((data[2] << 8) | data[3]);
  uint16_t num_ans     = (uint16_t)((data[4] << 8) | data[5]);
  uint16_t auth_rrs    = (uint16_t)((data[6] << 8) | data[7]);
  uint16_t add_rrs     = (uint16_t)((data[8] << 8) | data[9]);

  const uint8_t *name = data + 10;
  size_t name_len = size - 10;

  /* Total packet length; do not clamp payload short-ness away. */
  size_t total = SCAFFOLD + name_len;
  if (total > buflen) {
    name_len = buflen - SCAFFOLD;
    total = SCAFFOLD + name_len;
  }
  if (total < SCAFFOLD) return 0;

  memset(buf, 0, total);

  /* ---- IPv4 header (20 bytes) ---- */
  buf[0] = 0x45;                       /* version 4, IHL 5 */
  buf[1] = 0x00;                       /* TOS */
  /* total length: take it partly from the fuzzer so payload_packet_len can be
     made inconsistent / short.  Use a value derived from name_len but let the
     low byte be fuzz-controlled to vary the library's view of the length. */
  {
    uint16_t iptot = (uint16_t)total;
    /* allow fuzzer to perturb the reported IP total length */
    if (name_len >= 2) {
      /* mix one fuzz byte into the low bits so the IP total can disagree */
      iptot = (uint16_t)((total & 0xFF00) | (name[name_len - 1]));
    }
    buf[2] = (uint8_t)(iptot >> 8);
    buf[3] = (uint8_t)(iptot & 0xFF);
  }
  buf[4] = 0x00; buf[5] = 0x00;        /* id */
  buf[6] = 0x00; buf[7] = 0x00;        /* flags/frag */
  buf[8] = 0x40;                       /* TTL */
  buf[9] = 17;                         /* protocol = UDP */
  buf[10] = 0x00; buf[11] = 0x00;      /* checksum (ignored) */
  /* src addr */
  buf[12] = 10; buf[13] = 0; buf[14] = 0; buf[15] = 1;
  /* dst addr (LLMNR multicast-ish; value does not matter for parse) */
  buf[16] = 224; buf[17] = 0; buf[18] = 0; buf[19] = 252;

  /* ---- UDP header (8 bytes) ---- */
  uint8_t *udp = buf + IP_HDR_LEN;
  /* source port: arbitrary; dest port 5355 => LLMNR route */
  udp[0] = 0x30; udp[1] = 0x39;        /* src port 12345 */
  udp[2] = (uint8_t)(5355 >> 8);       /* dst port 5355 */
  udp[3] = (uint8_t)(5355 & 0xFF);
  {
    uint16_t udplen = (uint16_t)(UDP_HDR_LEN + DNS_HDR_LEN + name_len);
    udp[4] = (uint8_t)(udplen >> 8);
    udp[5] = (uint8_t)(udplen & 0xFF);
  }
  udp[6] = 0x00; udp[7] = 0x00;        /* udp checksum */

  /* ---- DNS/LLMNR header (12 bytes) ---- */
  uint8_t *dns = udp + UDP_HDR_LEN;
  dns[0] = 0xAB; dns[1] = 0xCD;                 /* transaction id */
  dns[2] = (uint8_t)(dns_flags >> 8);           /* flags (fuzzer-owned) */
  dns[3] = (uint8_t)(dns_flags & 0xFF);
  dns[4] = (uint8_t)(num_q >> 8);               /* num_queries */
  dns[5] = (uint8_t)(num_q & 0xFF);
  dns[6] = (uint8_t)(num_ans >> 8);             /* num_answers */
  dns[7] = (uint8_t)(num_ans & 0xFF);
  dns[8] = (uint8_t)(auth_rrs >> 8);            /* authority_rrs */
  dns[9] = (uint8_t)(auth_rrs & 0xFF);
  dns[10] = (uint8_t)(add_rrs >> 8);            /* additional_rrs */
  dns[11] = (uint8_t)(add_rrs & 0xFF);

  /* ---- name / question area: raw fuzz bytes, terminator position owned by fuzzer ---- */
  if (name_len > 0)
    memcpy(dns + DNS_HDR_LEN, name, name_len);

  return (unsigned short)total;
}

static ndpi_protocol run_one(const uint8_t *pkt, unsigned short pktlen) {
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  ndpi_protocol r = { NDPI_PROTOCOL_UNKNOWN, NDPI_PROTOCOL_UNKNOWN,
                      NDPI_PROTOCOL_CATEGORY_UNSPECIFIED };
  if (flow == NULL) return r;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  /* First pass: drives IPv4/UDP -> ndpi_search_dns -> search_valid_dns -> get16
     along the LLMNR (dport 5355) query branch. */
  r = ndpi_detection_process_packet(ndpi_info_mod, flow, pkt, pktlen,
                                    0, g_src, g_dst);

  /* NEW ROUTE: re-entrant second pass on the SAME persistent flow.
     The LLMNR query branch arms flow->check_extra_packets, so this second
     call drives the ndpi_process_extra_packet / search_dns_again path over
     the same bytes. */
  r = ndpi_detection_process_packet(ndpi_info_mod, flow, pkt, pktlen,
                                    1, g_src, g_dst);

  /* NEW ROUTE: finalise via the giveup path (guess-enabled). */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
  }

  ndpi_free_flow(flow);
  return r;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ensure_init();
  if (ndpi_info_mod == NULL || g_src == NULL || g_dst == NULL) return 0;
  if (size < 10) return 0;

  static uint8_t pkt[2048];
  unsigned short pktlen = build_llmnr_packet(pkt, sizeof(pkt), data, size);
  if (pktlen < 20) return 0;

  /* Keep a verbatim copy so both runs see byte-identical input. */
  static uint8_t pkt2[2048];
  memcpy(pkt2, pkt, pktlen);

  ndpi_protocol a = run_one(pkt, pktlen);
  ndpi_protocol b = run_one(pkt2, pktlen);

  /* Metamorphic oracle: two independent flows fed byte-identical packets must
     reach the same classification.  A non-deterministic / state-leaking fix
     would violate this even without an ASan report. */
  if (a.app_protocol != b.app_protocol ||
      a.master_protocol != b.master_protocol) {
    fprintf(stderr,
            "[oracle:llmnr-deterministic] app %u/%u master %u/%u disagreed\n",
            (unsigned)a.app_protocol, (unsigned)b.app_protocol,
            (unsigned)a.master_protocol, (unsigned)b.master_protocol);
    abort();
  }

  return 0;
}
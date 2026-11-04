#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

/*
 * H7: ndpi_search_ciscovpn — parallel dissector reached through the same
 * check_ndpi_tcp_flow_func callback table as the DNS crash.
 *
 * Root cause under test: dissectors in this callback table index
 * packet->payload[0..4] at FIXED offsets with no (or insufficient)
 * payload_packet_len guard before reading. ndpi_search_ciscovpn
 * dereferences payload[0..4] after only checking TCP ports (443/80/8008/
 * 8009/10000) — a TCP payload shorter than 5 bytes over those ports makes
 * the dissector over-read the heap-allocated packet copy. Same class of bug
 * (trusted fixed-offset read past payload_packet_len) as the DNS get16 crash.
 *
 * Route: build an IPv4 + TCP packet in the harness, destined to a CiscoVPN
 * port, with a 1-4 byte TCP payload, and drive it through the public
 * ndpi_detection_process_packet entry point. The fuzzer owns the few
 * payload bytes and the port selection, so it can explore all branches of
 * the CiscoVPN dissector (443/80/8008/8009/10000) and short-payload cases.
 *
 * This opens a NEW route into the region: it drives the same public API but
 * steers the flow into the CiscoVPN dissector (a sibling site in the same
 * callback table) rather than the DNS dissector, so the crash stack and the
 * dissector reached differ from the already-found DNS/H323 crashes.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/* Minimal IPv4 + TCP header layout (20 + 20 bytes) */
#define IP_HLEN  20
#define TCP_HLEN 20
#define HDR_LEN  (IP_HLEN + TCP_HLEN)

/* Candidate CiscoVPN ports the dissector keys on. */
static const u_int16_t ciscovpn_ports[] = { 443, 80, 8009, 8008, 10000 };

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL)
      return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /*
   * Carve controlling fields from the fuzz bytes:
   *   data[0]      -> port selector (which CiscoVPN port to use)
   *   data[1]      -> payload length selector (deliberately allow very small)
   *   data[2..]    -> raw TCP payload bytes (fuzzer owns the CiscoVPN magic)
   * We do NOT clamp the payload length to "safe" values: the whole point is
   * to let the dissector see a payload shorter than 5 bytes.
   */
  if (size < 2)
    return 0;

  u_int16_t dport = ciscovpn_ports[data[0] % (sizeof(ciscovpn_ports) / sizeof(ciscovpn_ports[0]))];
  u_int16_t sport = ciscovpn_ports[data[1] % (sizeof(ciscovpn_ports) / sizeof(ciscovpn_ports[0]))];

  const uint8_t *payload = data + 2;
  size_t avail = size - 2;

  /* Deliberately keep the payload tiny (0..8 bytes) so the CiscoVPN
     fixed-offset reads at payload[0..4] can run past the buffer. */
  size_t paylen = avail;
  if (paylen > 8)
    paylen = 8;

  unsigned short packetlen = (unsigned short)(HDR_LEN + paylen);

  /* Allocate exactly packetlen bytes so ASan catches any over-read of the
     packet copy the library makes. */
  uint8_t *pkt = (uint8_t *)malloc(packetlen);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, packetlen);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                     /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                     /* DSCP/ECN */
  pkt[2] = (uint8_t)(packetlen >> 8);/* total length hi */
  pkt[3] = (uint8_t)(packetlen & 0xff);/* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;      /* identification */
  pkt[6] = 0x40; pkt[7] = 0x00;      /* flags/frag */
  pkt[8] = 0x40;                     /* TTL */
  pkt[9] = 0x06;                     /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;    /* checksum (ignored) */
  /* src ip */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst ip */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header ---- */
  pkt[20] = (uint8_t)(sport >> 8);   /* source port hi */
  pkt[21] = (uint8_t)(sport & 0xff); /* source port lo */
  pkt[22] = (uint8_t)(dport >> 8);   /* dest port hi */
  pkt[23] = (uint8_t)(dport & 0xff); /* dest port lo */
  pkt[24] = 0x00; pkt[25] = 0x00; pkt[26] = 0x00; pkt[27] = 0x00; /* seq */
  pkt[28] = 0x00; pkt[29] = 0x00; pkt[30] = 0x00; pkt[31] = 0x00; /* ack */
  pkt[32] = 0x50;                    /* data offset = 5 (20 bytes), reserved */
  pkt[33] = 0x18;                    /* flags: PSH+ACK */
  pkt[34] = 0xff; pkt[35] = 0xff;    /* window */
  pkt[36] = 0x00; pkt[37] = 0x00;    /* checksum */
  pkt[38] = 0x00; pkt[39] = 0x00;    /* urgent ptr */

  /* ---- TCP payload (fuzzer-owned) ---- */
  if (paylen > 0)
    memcpy(pkt + HDR_LEN, payload, paylen);

  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* Steer the flow toward CiscoVPN before the generic dissection runs:
     explicitly guess the protocol based on the TCP ports we set. This is a
     public helper not previously driven on this route, and it primes
     flow->guessed_protocol_id so check_ndpi_tcp_flow_func calls the
     guessed dissector (CiscoVPN) directly. */
  {
    u_int8_t user_defined = 0;
    u_int16_t guessed = ndpi_guess_protocol_id(ndpi_info_mod, ndpi_flow,
                                               IPPROTO_TCP, sport, dport,
                                               &user_defined);
    (void)guessed;
    ndpi_flow->guessed_protocol_id = guessed;
    ndpi_flow->protocol_id_already_guessed = 1;
  }

  /* Drive the crafted packet through the real public entry point; this walks
     check_ndpi_tcp_flow_func -> ndpi_search_ciscovpn with a short payload. */
  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt, packetlen,
                                0, src, dst);

  ndpi_free_flow(ndpi_flow);
  free(pkt);
  return 0;
}
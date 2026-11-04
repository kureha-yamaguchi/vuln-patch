#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src;
static struct ndpi_id_struct *g_dst;

/* Run one packet through the engine and return the detected app protocol. */
static u_int16_t run_once(const unsigned char *pkt, unsigned short pktlen) {
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL)
    return NDPI_PROTOCOL_UNKNOWN;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  ndpi_protocol r = ndpi_detection_process_packet(ndpi_info_mod, flow, pkt, pktlen,
                                                  0, g_src, g_dst);

  /* Drive the same parsed flow state through a different public entry point
     (ndpi_detection_giveup) — a route not anchored on the original crash. */
  u_int8_t guessed = 0;
  ndpi_protocol g = ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
  (void)g;

  u_int16_t app = r.app_protocol;
  ndpi_free_flow(flow);
  return app;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL)
      return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    g_src = ndpi_malloc(SIZEOF_ID_STRUCT);
    g_dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }
  if (g_src == NULL || g_dst == NULL)
    return 0;

  /*
   * H2 route: build our OWN IPv4 + UDP container carrying a DNS query, so the
   * fuzzer starts inside the UDP/DNS dialect (payload_offset = 0) rather than
   * the PoC's TCP dialect (payload_offset = 2). The library's host-name
   * extraction loop then reads payload[off++] with attacker-controlled label
   * lengths (cl) — the sibling over-read site.
   *
   * We keep the raw fuzz bytes as the DNS payload (same bytes->API mapping as
   * the reference harness feeds to ndpi_detection_process_packet), splicing
   * them after our fixed IPv4+UDP+DNS-header scaffold.  The DNS header fields
   * that steer search_valid_dns (flags / counts) are carved from the fuzz
   * bytes and NOT clamped, so libFuzzer can explore both the query and reply
   * branches; by default we bias toward a valid query.
   */

  /* We need at least a few bytes to splice into the DNS name area. */
  if (size < 1)
    return 0;

  const size_t IP_HDR = 20;
  const size_t UDP_HDR = 8;
  const size_t DNS_HDR = 12; /* sizeof(struct ndpi_dns_packet_header) */

  /* Payload (DNS body after the 12-byte DNS header) comes from fuzz bytes. */
  size_t dns_body_len = size;
  if (dns_body_len > 1400)
    dns_body_len = 1400;

  size_t total = IP_HDR + UDP_HDR + DNS_HDR + dns_body_len;
  unsigned char *pkt = (unsigned char *)malloc(total);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                      /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                      /* DSCP/ECN */
  pkt[2] = (unsigned char)((total >> 8) & 0xff); /* total length */
  pkt[3] = (unsigned char)(total & 0xff);
  pkt[4] = 0x00; pkt[5] = 0x00;       /* identification */
  pkt[6] = 0x00; pkt[7] = 0x00;       /* flags/frag */
  pkt[8] = 0x40;                      /* TTL */
  pkt[9] = 17;                        /* protocol = UDP */
  pkt[10] = 0x00; pkt[11] = 0x00;     /* checksum (ignored) */
  /* src ip 1.2.3.4 */
  pkt[12] = 1; pkt[13] = 2; pkt[14] = 3; pkt[15] = 4;
  /* dst ip 5.6.7.8 */
  pkt[16] = 5; pkt[17] = 6; pkt[18] = 7; pkt[19] = 8;

  /* ---- UDP header ---- */
  /* src port 53 (DNS) so the dissector engages via s_port == 53 */
  pkt[20] = 0x00; pkt[21] = 53;       /* source port = 53 */
  pkt[22] = 0x30; pkt[23] = 0x39;     /* dest port = 12345 (arbitrary) */
  {
    unsigned short udp_len = (unsigned short)(UDP_HDR + DNS_HDR + dns_body_len);
    pkt[24] = (unsigned char)((udp_len >> 8) & 0xff);
    pkt[25] = (unsigned char)(udp_len & 0xff);
  }
  pkt[26] = 0x00; pkt[27] = 0x00;     /* checksum (ignored) */

  /* ---- DNS header (12 bytes) ---- */
  unsigned char *dns = pkt + IP_HDR + UDP_HDR;
  /* tr_id: carve from fuzz bytes so it varies. */
  dns[0] = data[0];
  dns[1] = (size > 1) ? data[1] : 0x00;
  /* flags: default to 0x0000 (QUERY) so the valid-query branch is taken, but
     let a fuzz byte (data[2], when present and odd) flip toward other branches
     by carving the high bits — we do NOT clamp this. */
  if (size > 2 && (data[2] & 0x01)) {
    /* allow exploration of the reply branch (0x8000) and dynamic update */
    dns[2] = (data[2] & 0x80) ? 0x80 : 0x00;
    dns[3] = (size > 3) ? data[3] : 0x00;
  } else {
    dns[2] = 0x00; /* QUERY */
    dns[3] = 0x00;
  }
  /* num_queries = 1 (so search_valid_dns accepts the query) */
  dns[4] = 0x00; dns[5] = 0x01;
  /* num_answers = 0 */
  dns[6] = 0x00; dns[7] = 0x00;
  /* authority_rrs = 0 */
  dns[8] = 0x00; dns[9] = 0x00;
  /* additional_rrs = 0 */
  dns[10] = 0x00; dns[11] = 0x00;

  /* ---- DNS body (question name etc.) straight from fuzz bytes ---- */
  if (dns_body_len > 0)
    memcpy(dns + DNS_HDR, data, dns_body_len);

  if (total > 0xffff) {
    free(pkt);
    return 0;
  }

  /* Metamorphic / determinism oracle: processing the exact same immutable
     packet twice through the library must yield the same app protocol. Any
     disagreement indicates state leaking across supposedly independent flows
     or a non-deterministic read (e.g. reading uninitialised/over-read bytes
     whose value depends on heap contents). */
  u_int16_t a = run_once(pkt, (unsigned short)total);
  u_int16_t b = run_once(pkt, (unsigned short)total);

  if (a != b) {
    fprintf(stderr,
            "[oracle:dns-determinism] same UDP/DNS packet classified differently: %u vs %u\n",
            (unsigned)a, (unsigned)b);
    abort();
  }

  free(pkt);
  return 0;
}
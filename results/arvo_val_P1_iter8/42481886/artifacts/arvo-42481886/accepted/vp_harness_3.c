#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* Minimal IPv4 + UDP header sizes */
#define IP4_HLEN 20
#define UDP_HLEN 8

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
  if (src == NULL || dst == NULL)
    return 0;

  /*
   * We build an IPv4 + UDP + DNS-query container in the harness so the
   * fuzzer starts inside the right dialect. Transport is UDP (payload_offset=0)
   * so ndpi_search_dns is reached via check_ndpi_udp_flow_func, deliberately
   * AVOIDING the TCP callback loop (and thus the unrelated OSCAR dissector).
   *
   * DNS payload layout (12-byte header then name):
   *   tr_id(2) flags(2) num_queries(2) num_answers(2) authority(2) additional(2)
   * For the query branch:  flags & FLAGS_MASK == 0x0000, num_queries in [1..MAX],
   *   num_answers == 0, authority_rrs == 0.
   *
   * The fuzzer owns the DNS name region (label-length byte cl + name bytes),
   * which drives 'off' in the host_server_name extraction loop toward
   * payload_packet_len and feeds search_valid_dns's unchecked get16.
   */

  /* Need at least a few bytes of DNS payload to be interesting. */
  if (size < 4)
    return 0;

  /* The DNS header is 12 bytes; we let the fuzzer supply the name (and we
     splice fixed/controlled bytes into the header fields that gate the
     query branch). Cap total to keep per-input work small. */
  size_t dns_name_len = size;
  if (dns_name_len > 1200)
    dns_name_len = 1200;

  const size_t dns_hdr_len = 12;
  size_t dns_len = dns_hdr_len + dns_name_len;
  size_t total = IP4_HLEN + UDP_HLEN + dns_len;
  if (total > 0xFFFF)
    return 0;

  /* Allocate exact size so overreads are detected by ASan. */
  uint8_t *pkt = (uint8_t *)malloc(total);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                 /* TOS */
  pkt[2] = (uint8_t)((total >> 8) & 0xFF);  /* total length hi */
  pkt[3] = (uint8_t)(total & 0xFF);         /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;  /* id */
  pkt[6] = 0x00; pkt[7] = 0x00;  /* flags/frag */
  pkt[8] = 0x40;                 /* TTL */
  pkt[9] = 0x11;                 /* protocol = UDP (17) */
  pkt[10] = 0x00; pkt[11] = 0x00;/* header checksum (ignored) */
  /* src ip */
  pkt[12] = 0x0a; pkt[13] = 0x00; pkt[14] = 0x00; pkt[15] = 0x01;
  /* dst ip */
  pkt[16] = 0x0a; pkt[17] = 0x00; pkt[18] = 0x00; pkt[19] = 0x02;

  /* ---- UDP header ---- */
  uint8_t *udp = pkt + IP4_HLEN;
  /* src port 53 to gate DNS (s_port == 53) */
  udp[0] = 0x00; udp[1] = 0x35;  /* 53 */
  /* dst port: let the fuzzer's first byte optionally select 5355 (LLMNR)
     vs a generic high port, but keep 53 reachable via src port anyway. */
  udp[2] = 0x00; udp[3] = 0x35;  /* 53 */
  {
    uint16_t ulen = (uint16_t)(UDP_HLEN + dns_len);
    udp[4] = (uint8_t)((ulen >> 8) & 0xFF);
    udp[5] = (uint8_t)(ulen & 0xFF);
  }
  udp[6] = 0x00; udp[7] = 0x00;  /* checksum (ignored) */

  /* ---- DNS payload ---- */
  uint8_t *dns = udp + UDP_HLEN;

  /* tr_id */
  dns[0] = data[0];
  dns[1] = data[1];
  /* flags: force the QUERY branch (flags & FLAGS_MASK == 0x0000).
     FLAGS_MASK masks QR/opcode bits; 0x0000 is a plain standard query. */
  dns[2] = 0x00;
  dns[3] = 0x00;
  /* num_queries = 1 (must be 1..NDPI_MAX_DNS_REQUESTS) */
  dns[4] = 0x00;
  dns[5] = 0x01;
  /* num_answers = 0 */
  dns[6] = 0x00;
  dns[7] = 0x00;
  /* authority_rrs = 0 */
  dns[8] = 0x00;
  dns[9] = 0x00;
  /* additional_rrs: leave fuzzer-controlled-ish but 0 is fine; keep 0 */
  dns[10] = 0x00;
  dns[11] = 0x00;

  /* The DNS name: let the fuzzer drive the whole label/name region so that
     the label length byte cl + following bytes push 'off' to the boundary,
     and so search_valid_dns scans for '\0' up to payload_packet_len and then
     calls get16 with x possibly at the very edge. */
  memcpy(dns + dns_hdr_len, data, dns_name_len);

  /* ---- First packet: drive the DNS query path ---- */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, flow,
                                pkt, (unsigned short)total,
                                0, src, dst);

  /* NEW ROUTE: on the fixed build (where the DNS overread is gone) the whole
     harness runs, so we exercise a public entry point not used by prior
     harnesses -- ndpi_detection_giveup -- against the same parsed flow state.
     This drives ndpi_detection_giveup / guess / category logic over the
     region with the DNS-derived flow state. */
  {
    u_int8_t guessed = 0;
    ndpi_protocol gp = ndpi_detection_giveup(ndpi_info_mod, flow,
                                             1 /* enable_guess */, &guessed);
    (void)gp;
    (void)guessed;
  }

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
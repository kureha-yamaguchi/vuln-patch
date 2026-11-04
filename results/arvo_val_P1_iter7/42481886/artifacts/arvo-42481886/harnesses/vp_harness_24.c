#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/* IPv4 header = 20 bytes, UDP header = 8 bytes */
#define IP_HDR_LEN 20
#define UDP_HDR_LEN 8
#define DNS_HDR_LEN 12

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /*
   * We need at least room for the fuzzer to supply a DNS name body after the
   * fixed headers. Require a few bytes of name payload so the extraction loop
   * in ndpi_search_dns has something attacker-controlled to walk.
   */
  if (size < 2)
    return 0;

  /*
   * Build an IPv4 + UDP + DNS-query container in the harness. The fuzz bytes
   * (data, size) are spliced in AFTER the 12-byte DNS header as the DNS
   * question name, so the fuzzer owns the label-length bytes (cl) and name
   * content that H2 trusts. The PoC maps 1:1: its bytes become the question
   * body, and search_valid_dns -> get16 is still reachable via the terminator.
   */

  size_t name_len = size;                 /* fuzzer-owned DNS name body */
  size_t dns_total = DNS_HDR_LEN + name_len;
  size_t udp_total = UDP_HDR_LEN + dns_total;
  size_t pkt_len   = IP_HDR_LEN + udp_total;

  if (pkt_len > 0xffff)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(pkt_len);
  if (!pkt)
    return 0;
  memset(pkt, 0, pkt_len);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                          /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                          /* DSCP/ECN */
  pkt[2] = (uint8_t)((pkt_len >> 8) & 0xff);  /* total length hi */
  pkt[3] = (uint8_t)(pkt_len & 0xff);         /* total length lo */
  /* id, flags, frag = 0 */
  pkt[8] = 0x40;                          /* TTL */
  pkt[9] = 17;                            /* protocol = UDP -> payload_offset 0 */
  /* checksum left 0 (nDPI doesn't verify) */
  /* src ip 1.2.3.4 */
  pkt[12] = 1; pkt[13] = 2; pkt[14] = 3; pkt[15] = 4;
  /* dst ip 5.6.7.8 */
  pkt[16] = 5; pkt[17] = 6; pkt[18] = 7; pkt[19] = 8;

  /* ---- UDP header ---- */
  uint8_t *udp = pkt + IP_HDR_LEN;
  /* source port 53 (DNS) so the s_port==53 gate opens */
  udp[0] = 0x00; udp[1] = 53;             /* src port = 53 */
  udp[2] = 0xaa; udp[3] = 0xbb;           /* dst port = arbitrary */
  udp[4] = (uint8_t)((udp_total >> 8) & 0xff);
  udp[5] = (uint8_t)(udp_total & 0xff);
  udp[6] = 0x00; udp[7] = 0x00;           /* checksum */

  /* ---- DNS header (12 bytes) ----
   * Craft a valid QUERY so search_valid_dns returns valid and the
   * host-name extraction loop in ndpi_search_dns runs (H2 site).
   *   flags = 0x0000 (QR=0 query, FLAGS_MASK branch)
   *   num_queries = 1, num_answers = 0, authority_rrs = 0, additional_rrs = 0
   */
  uint8_t *dns = udp + UDP_HDR_LEN;
  dns[0] = 0x12; dns[1] = 0x34;           /* tr_id */
  dns[2] = 0x00; dns[3] = 0x00;           /* flags = 0x0000 QUERY */
  dns[4] = 0x00; dns[5] = 0x01;           /* num_queries = 1 */
  dns[6] = 0x00; dns[7] = 0x00;           /* num_answers = 0 */
  dns[8] = 0x00; dns[9] = 0x00;           /* authority_rrs = 0 */
  dns[10] = 0x00; dns[11] = 0x00;         /* additional_rrs = 0 */

  /* ---- DNS question body: fuzzer-owned label lengths + name content ----
   * Splice the raw fuzz bytes here. These include the attacker-controlled
   * label-length byte (cl) that the name-extraction loop trusts, and whether
   * a '\0' terminator appears (which drives the get16(query_type) read too).
   */
  memcpy(dns + DNS_HDR_LEN, data, name_len);

  /* ---- Process the packet: drives ndpi_detection_process_packet ->
   *      check_ndpi_udp_flow_func -> ndpi_search_dns -> search_valid_dns ->
   *      get16, and the H2 host-name extraction loop. ---- */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!flow) { free(pkt); return 0; }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt, (unsigned short)pkt_len,
                                0, src, dst);

  /*
   * Metamorphic / invariant oracle: after ndpi_search_dns ran, the extracted
   * host name MUST be NUL-terminated within its own buffer. If the trusted-cl
   * label loop overran, j could exceed the buffer bound or leave an
   * unterminated name. Any correct implementation guarantees a terminator in
   * [0, sizeof(host_server_name)). This catches a fix that silences the
   * sanitizer symptom but still writes out-of-bound host-name data.
   */
  {
    size_t cap = sizeof(flow->host_server_name);
    size_t k;
    int terminated = 0;
    for (k = 0; k < cap; k++) {
      if (flow->host_server_name[k] == '\0') { terminated = 1; break; }
    }
    if (!terminated) {
      fprintf(stderr, "[oracle:dns_hostname_unterminated] host_server_name has no NUL within %zu bytes\n", cap);
      abort();
    }
  }

  /*
   * NEW ROUTE: for a DNS query, ndpi_search_dns sets check_extra_packets=1 and
   * registers search_dns_again as the extra-packets function. Feed the SAME
   * flow a second packet so ndpi_detection_process_packet takes the
   * check_extra_packets branch -> ndpi_process_extra_packet -> ndpi_check_flow_func
   * -> search_dns_again -> ndpi_search_dns again (re-entrant DNS parse), a path
   * the plain reference harness never drives.
   */
  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt, (unsigned short)pkt_len,
                                1, src, dst);

  /*
   * Also exercise ndpi_detection_giveup against the now-populated flow: a
   * public entry point that forces guessing / final categorisation over the
   * DNS-parsed state.
   */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
  }

  ndpi_free_flow(flow);
  free(pkt);

  return 0;
}
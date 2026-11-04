#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/* Build an IPv4 + TCP header in-place; return total length. */
static int build_ipv4_tcp(uint8_t *pkt, int cap,
                          uint16_t sport, uint16_t dport,
                          const uint8_t *payload, int plen) {
  int iphlen = 20, tcphlen = 20;
  int total = iphlen + tcphlen + plen;
  if (total > cap) return -1;
  memset(pkt, 0, iphlen + tcphlen);

  /* IPv4 header */
  pkt[0] = 0x45;                 /* version 4, IHL 5 */
  pkt[1] = 0x00;
  pkt[2] = (total >> 8) & 0xff;  /* total length */
  pkt[3] = total & 0xff;
  pkt[8] = 64;                   /* TTL */
  pkt[9] = 6;                    /* protocol = TCP */
  /* src/dst addr left zero */

  /* TCP header at offset 20 */
  uint8_t *tcp = pkt + iphlen;
  tcp[0] = (sport >> 8) & 0xff;
  tcp[1] = sport & 0xff;
  tcp[2] = (dport >> 8) & 0xff;
  tcp[3] = dport & 0xff;
  tcp[12] = (tcphlen / 4) << 4;  /* data offset = 5 words */
  tcp[13] = 0x18;                /* PSH|ACK */

  if (plen > 0 && payload)
    memcpy(pkt + iphlen + tcphlen, payload, plen);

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
  if (src == NULL || dst == NULL)
    return 0;

  /*
   * Route goal: drive the DNS dissector's search_valid_dns/get16 path,
   * NOT the parallel TCP dissectors (ciscovpn / fix / h323) that share
   * only the generic dispatcher.  We force a DNS container:
   *   - TCP, with dest port 53 (so ndpi_search_dns engages, payload_offset=2)
   *   - a DNS-over-TCP payload shaped from the fuzz bytes.
   * The DNS header itself (flags/counts) steers into the query or reply
   * branch where the unguarded get16 lives.
   */

  if (size < 1)
    return 0;

  /*
   * TCP DNS payload layout (search_valid_dns uses payload_offset=2):
   *   [0..1]   2-byte TCP-DNS length prefix (payload_offset)
   *   [2..13]  12-byte DNS header
   *   [14..]   question / answer section
   * We let the fuzzer own everything from the DNS header onwards, and
   * splice in a fixed 2-byte TCP length prefix so the dialect is right.
   */

  /* dns payload = 2-byte prefix + remaining fuzz bytes (the DNS message) */
  int dns_len = (int)size + 2;
  if (dns_len < 1) return 0;
  if (dns_len > 1500) dns_len = 1500;

  uint8_t *dnsbuf = (uint8_t *)malloc(dns_len);
  if (!dnsbuf) return 0;
  dnsbuf[0] = 0x00;                 /* TCP-DNS length prefix hi (payload_offset) */
  dnsbuf[1] = (uint8_t)((dns_len - 2) & 0xff); /* lo */
  {
    int copy = dns_len - 2;
    if (copy > (int)size) copy = (int)size;
    if (copy > 0) memcpy(dnsbuf + 2, data, copy);
  }

  uint8_t pkt[1600];
  int total = build_ipv4_tcp(pkt, sizeof(pkt), 53, 53, dnsbuf, dns_len);
  if (total < 0) {
    free(dnsbuf);
    return 0;
  }

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!flow) {
    free(dnsbuf);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* ---- ANCHOR: the original crash call, now via a DNS-over-TCP container ---- */
  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                (unsigned short)total, 0, src, dst);

  /*
   * ---- NEW ROUTE: drive the SAME parsed flow deeper through entry
   * points no accepted harness drives in this combination.
   *
   * ndpi_search_dns sets flow->check_extra_packets=1 + extra_packets_func
   * on a query; feeding a second packet makes ndpi_detection_process_packet
   * take the ndpi_process_extra_packet branch -> search_dns_again ->
   * ndpi_search_dns again, re-entering search_valid_dns/get16 on a fresh
   * container.  This exercises the re-entrant DNS path.
   */
  {
    /* second DNS packet: a reply (QR=1) so we touch the reply branch too */
    uint8_t *dns2 = (uint8_t *)malloc(dns_len);
    if (dns2) {
      memcpy(dns2, dnsbuf, dns_len);
      if (dns_len >= 5) {
        /* set QR bit in DNS flags (byte offset 2 in header = payload[2+2]) */
        dns2[4] |= 0x80;
      }
      uint8_t pkt2[1600];
      int total2 = build_ipv4_tcp(pkt2, sizeof(pkt2), 53, 53, dns2, dns_len);
      if (total2 > 0) {
        ndpi_detection_process_packet(ndpi_info_mod, flow, pkt2,
                                      (unsigned short)total2, 1, src, dst);
      }
      free(dns2);
    }
  }

  /*
   * ---- NEW ROUTE: giveup / guess chain that no accepted harness combines
   * with the DNS-over-TCP container.  These walk ndpi_guess_protocol_id and
   * the category-fill code over the same flow state.
   */
  {
    u_int8_t guessed = 0;
    ndpi_protocol r = ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);

    u_int8_t user_defined = 0;
    u_int16_t gid = ndpi_guess_protocol_id(ndpi_info_mod, flow,
                                           6 /* TCP */, 53, 53, &user_defined);

    /* Exercise the proto-name lookup over the guessed id. */
    char *n1 = ndpi_get_proto_name(ndpi_info_mod, r.app_protocol);
    char *n2 = ndpi_get_proto_name(ndpi_info_mod, gid);

    /*
     * ORACLE: ndpi_get_proto_name must never return NULL for an id the
     * library itself produced; a correct implementation returns a valid
     * (possibly "Unknown") string for any in-range protocol id.
     */
    if (n1 == NULL || n2 == NULL) {
      fprintf(stderr,
              "[oracle:proto_name_null] get_proto_name returned NULL for a "
              "library-produced id (app=%u guessed=%u)\n",
              (unsigned)r.app_protocol, (unsigned)gid);
      abort();
    }
  }

  ndpi_free_flow(flow);
  free(dnsbuf);
  return 0;
}
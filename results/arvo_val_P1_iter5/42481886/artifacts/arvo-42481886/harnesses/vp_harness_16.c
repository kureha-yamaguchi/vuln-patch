#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/*
 * H4: ndpi_search_dns host_server_name extraction loop.
 *
 * We build an IPv4+UDP DNS query container in the harness, with a valid
 * 12-byte DNS header (flags=0x0000, num_queries=1, no answers/authority),
 * then splice the fuzz bytes directly into the DNS message body (label
 * bytes with attacker-controlled length prefixes). This drives
 * ndpi_search_dns past search_valid_dns (is_query path) into the
 * host-name extraction while() loop, which walks label lengths taken
 * from the packet.
 *
 * NEW ROUTE vs. accepted set: after the packet-processing anchor, we also
 * drive the same parsed flow state through public entry points no accepted
 * harness calls -- ndpi_guess_undetected_protocol() and
 * ndpi_protocol2name() -- so on the fixed build the host-name extraction
 * loop is explored and these sibling APIs run on the result.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /* Build an IPv4 + UDP DNS query packet in the harness. */
  /* IPv4 header: 20 bytes, UDP header: 8 bytes, DNS header: 12 bytes. */
  const size_t IP_HDR = 20;
  const size_t UDP_HDR = 8;
  const size_t DNS_HDR = 12;
  const size_t fixed = IP_HDR + UDP_HDR + DNS_HDR;

  /* Need at least a couple of body bytes for the fuzzer to work with. */
  if (size < 2)
    return 0;

  /* The fuzz bytes become the DNS message body (the label section). */
  size_t body_len = size;
  size_t total = fixed + body_len;
  if (total > 0xffff)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (!pkt)
    return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                  /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                  /* DSCP/ECN */
  pkt[2] = (uint8_t)((total >> 8) & 0xff); /* total length hi */
  pkt[3] = (uint8_t)(total & 0xff);        /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;   /* id */
  pkt[6] = 0x00; pkt[7] = 0x00;   /* flags/frag */
  pkt[8] = 0x40;                  /* ttl */
  pkt[9] = 17;                    /* protocol = UDP */
  pkt[10] = 0x00; pkt[11] = 0x00; /* checksum (unchecked) */
  /* src addr */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst addr */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- UDP header ---- */
  size_t udp_len = UDP_HDR + DNS_HDR + body_len;
  /* source port: arbitrary, dest port: 53 so ndpi_search_dns engages */
  pkt[20] = 0x30; pkt[21] = 0x39; /* src port 12345 */
  pkt[22] = 0x00; pkt[23] = 0x35; /* dst port 53 */
  pkt[24] = (uint8_t)((udp_len >> 8) & 0xff);
  pkt[25] = (uint8_t)(udp_len & 0xff);
  pkt[26] = 0x00; pkt[27] = 0x00; /* checksum (unchecked) */

  /* ---- DNS header (12 bytes), QUERY ---- */
  size_t d = IP_HDR + UDP_HDR;
  pkt[d + 0] = 0x12; pkt[d + 1] = 0x34; /* transaction id */
  pkt[d + 2] = 0x00; pkt[d + 3] = 0x00; /* flags = 0x0000 -> query */
  pkt[d + 4] = 0x00; pkt[d + 5] = 0x01; /* num_queries = 1 */
  pkt[d + 6] = 0x00; pkt[d + 7] = 0x00; /* num_answers = 0 */
  pkt[d + 8] = 0x00; pkt[d + 9] = 0x00; /* authority_rrs = 0 */
  pkt[d + 10] = 0x00; pkt[d + 11] = 0x00; /* additional_rrs = 0 */

  /* ---- DNS body: fuzzer-owned label bytes (attacker label lengths) ---- */
  memcpy(pkt + fixed, data, body_len);

  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!ndpi_flow) {
    free(pkt);
    return 0;
  }
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* Anchor: drive the crafted DNS query through the real packet pipeline;
     this reaches search_valid_dns (is_query) and the host-name loop. */
  ndpi_protocol proto =
      ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt,
                                    (unsigned short)total, 0, src, dst);

  /* NEW ROUTE: exercise public sibling APIs no accepted harness calls,
     feeding them the state produced by the host-name extraction above. */

  /* ndpi_guess_undetected_protocol over UDP with the crafted ports. */
  u_int16_t guessed =
      ndpi_guess_undetected_protocol(ndpi_info_mod, ndpi_flow,
                                     IPPROTO_UDP, 12345, 53, 12345, 53);
  (void)guessed;

  /* ndpi_protocol2name renders the detected protocol pair into a buffer. */
  char namebuf[64];
  namebuf[0] = '\0';
  ndpi_protocol2name(ndpi_info_mod, proto, namebuf, sizeof(namebuf));
  (void)namebuf;

  ndpi_free_flow(ndpi_flow);
  free(pkt);

  return 0;
}
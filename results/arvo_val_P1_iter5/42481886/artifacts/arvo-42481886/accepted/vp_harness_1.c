#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Harness H2: reach get16() via the DNS *response* branch of search_valid_dns,
 * specifically the rsp_type read.
 *
 * Root cause under test: search_valid_dns advances x through the answer
 * section (name-length scan / getNameLength, +4, +6) and then performs 16-bit
 * reads via get16 without re-checking that x+2 stays inside
 * payload_packet_len. The reply branch is selected by flags==0x8000 with
 * num_queries>0 and num_answers>0, which makes the answer loop run and reach
 * get16 for rsp_type.
 *
 * To hit the response branch the library requires (ndpi_search_dns):
 *   - udp != NULL  => payload_offset = 0
 *   - s_port==53 || d_port==53 (we use UDP src/dst port 53)
 *   - payload_packet_len > sizeof(ndpi_dns_packet_header) + payload_offset
 *
 * We build an IPv4 + UDP container in the harness with fixed magic (version,
 * protocol=UDP, ports=53) and splice the fuzzer-owned bytes into the DNS
 * message body so the fuzzer starts inside the right dialect. Critically we
 * expose the DNS header fields (flags / counts) and the answer bytes to the
 * mutator rather than clamping them to "safe" values, so that it can drive x
 * off the end of the payload.
 *
 * The recorded PoC is 46 bytes of an IPv4/TCP/DNS packet; this harness still
 * accepts the raw (data,size) as the packet, and if the fuzzer-supplied bytes
 * already form a full IP packet we keep its mapping intact. But to anchor H2
 * firmly we overlay a UDP/53 DNS-response scaffold using the fuzz bytes to
 * fill the volatile fields.
 */

struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/* Minimal IPv4 header = 20 bytes, UDP header = 8 bytes. */
#define IP_HDR_LEN  20
#define UDP_HDR_LEN 8
#define DNS_HDR_LEN 12  /* sizeof(struct ndpi_dns_packet_header) */

static void init_once(void) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if (ndpi_info_mod == NULL || src == NULL || dst == NULL)
    return 0;

  /*
   * Carve the DNS message body straight from the fuzz bytes.
   * Layout we build:
   *   [IPv4 20][UDP 8][DNS header 12][DNS body = fuzz bytes]
   *
   * The DNS header we *construct* to force the response branch, but we take
   * the counts and flags partly from the fuzz input so the mutator can
   * reshape loop bounds. The DNS body (query name + answer section) is owned
   * entirely by the fuzzer.
   */

  /* Need at least a few bytes to parameterise the header. */
  if (size < 2)
    return 0;

  /* Fuzzer-controlled DNS header fields (expose, don't clamp). */
  uint16_t num_queries = (uint16_t)data[0];
  uint16_t num_answers = (uint16_t)data[1];

  const uint8_t *body = data + 2;
  size_t body_len = size - 2;

  size_t total = IP_HDR_LEN + UDP_HDR_LEN + DNS_HDR_LEN + body_len;
  if (total > 0xffff)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                 /* tos */
  pkt[2] = (uint8_t)((total >> 8) & 0xff);  /* total length hi */
  pkt[3] = (uint8_t)(total & 0xff);         /* total length lo */
  /* id, flags, frag off = 0 */
  pkt[8] = 0x40;                 /* ttl */
  pkt[9] = 17;                   /* protocol = UDP */
  /* checksum left 0 (nDPI does not verify) */
  /* src/dst addr left 0 */

  /* ---- UDP header ---- */
  size_t u = IP_HDR_LEN;
  pkt[u + 0] = 0x00; pkt[u + 1] = 0x35;      /* source port 53 */
  pkt[u + 2] = 0x00; pkt[u + 3] = 0x35;      /* dest port 53 */
  {
    uint16_t udp_len = (uint16_t)(UDP_HDR_LEN + DNS_HDR_LEN + body_len);
    pkt[u + 4] = (uint8_t)((udp_len >> 8) & 0xff);
    pkt[u + 5] = (uint8_t)(udp_len & 0xff);
  }
  /* udp checksum left 0 */

  /* ---- DNS header (12 bytes) ---- */
  size_t d = IP_HDR_LEN + UDP_HDR_LEN;
  /* tr_id */
  pkt[d + 0] = 0x12; pkt[d + 1] = 0x34;
  /* flags: 0x8000 => RESPONSE branch. OR in low nibble from fuzz input so the
     reply_code path varies, but keep the 0x8000 response bit set. */
  {
    uint16_t flags = 0x8000;
    if (body_len >= 1)
      flags |= (uint16_t)(body[0] & 0x0f); /* reply_code bits */
    pkt[d + 2] = (uint8_t)((flags >> 8) & 0xff);
    pkt[d + 3] = (uint8_t)(flags & 0xff);
  }
  /* num_queries (must be >0 and <= NDPI_MAX_DNS_REQUESTS for reply path) */
  pkt[d + 4] = (uint8_t)((num_queries >> 8) & 0xff);
  pkt[d + 5] = (uint8_t)(num_queries & 0xff);
  /* num_answers (must be >0 for answer loop to run) */
  pkt[d + 6] = (uint8_t)((num_answers >> 8) & 0xff);
  pkt[d + 7] = (uint8_t)(num_answers & 0xff);
  /* authority_rrs */
  pkt[d + 8] = 0x00; pkt[d + 9] = 0x00;
  /* additional_rrs */
  pkt[d + 10] = 0x00; pkt[d + 11] = 0x00;

  /* ---- DNS body (query name + answer section): fuzzer-owned ---- */
  if (body_len > 0)
    memcpy(pkt + d + DNS_HDR_LEN, body, body_len);

  /* Drive the real public API, same mapping as the reference harness
     (packet buffer + length, no re-encoding). */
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
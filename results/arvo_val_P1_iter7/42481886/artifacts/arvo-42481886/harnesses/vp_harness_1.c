#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * H2: ndpi_search_dns host-name extraction loop.
 *
 * Root cause under test: after search_valid_dns() returns "valid" for a DNS
 * query (QR=0, num_queries>0, num_answers==0, authority_rrs==0), ndpi_search_dns
 * walks flow->packet.payload starting at off = sizeof(dns_header)+payload_offset
 * and, for each label, reads cl = payload[off++] then the loop body reads
 * payload[off++] cl times.  The bound `off + cl >= payload_packet_len` is checked
 * against an attacker-controlled label length cl; compressed-name handling and
 * the per-byte advance trust the packet bytes.  A different off/cl layout than
 * the recorded PoC can over-read.
 *
 * Strategy: build an IPv4 + (TCP or UDP) container with source/dest port 53 so
 * ndpi_search_dns runs, splice a 12-byte DNS header whose flags/counts are
 * carved from the fuzz bytes (QR=0 query branch favoured, but we let the fuzzer
 * own them so it can pivot into the reply branch too), and hand the rest of the
 * fuzz bytes to the library as the DNS question section (label lengths + name
 * content).  We keep the reference harness's (data,size)-to-API mapping for the
 * payload region so the recorded PoC remains a valid seed, while prepending a
 * clean container the fuzzer starts inside.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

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
   * Carve controlling fields:
   *   byte 0      : transport selector (bit0 -> TCP vs UDP), rest spare
   *   byte 1      : DNS flags high byte (fuzzer-owned; QR etc.)
   *   byte 2      : DNS flags low byte
   *   byte 3..10  : num_queries/num_answers/authority_rrs/additional_rrs
   *   byte 11..   : DNS question section (labels: length bytes + name content)
   *
   * We require a minimum so the container and a trivial DNS header fit.
   */
  if (size < 12)
    return 0;

  uint8_t use_tcp = (data[0] & 1);

  /* DNS payload = fuzz bytes [1 .. end]: header fields then question section. */
  const uint8_t *dns_in = data + 1;
  size_t dns_in_len = size - 1;

  /* We need at least a 12-byte DNS header to splice. */
  if (dns_in_len < 12)
    return 0;

  /* Build the full L3/L4 + DNS packet in a heap buffer so ASAN sizes it tight. */
  size_t ip_hdr_len = 20;
  size_t l4_hdr_len = use_tcp ? 20 : 8;

  size_t total = ip_hdr_len + l4_hdr_len + dns_in_len;
  if (total > 0xFFFF)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (!pkt)
    return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                       /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                       /* TOS */
  pkt[2] = (uint8_t)((total >> 8) & 0xFF);  /* total length high */
  pkt[3] = (uint8_t)(total & 0xFF);         /* total length low  */
  /* id / flags / frag = 0 */
  pkt[8] = 0x40;                       /* TTL */
  pkt[9] = use_tcp ? 6 : 17;           /* protocol: TCP or UDP */
  /* checksum left zero (library does not verify) */
  /* src/dst addr left zero */

  /* ---- L4 header ---- */
  uint8_t *l4 = pkt + ip_hdr_len;
  /* source + dest port = 53 so the DNS port check fires either way */
  l4[0] = 0x00; l4[1] = 53;            /* source port 53 */
  l4[2] = 0x00; l4[3] = 53;            /* dest port 53   */

  if (use_tcp) {
    /* TCP: seq/ack zero, data offset = 5 (20 bytes) in high nibble of byte 12 */
    l4[12] = 0x50;                     /* data offset 5, no flags set here */
    l4[13] = 0x18;                     /* PSH|ACK, gives payload presence */
  } else {
    /* UDP: length + checksum */
    size_t udp_len = l4_hdr_len + dns_in_len;
    l4[4] = (uint8_t)((udp_len >> 8) & 0xFF);
    l4[5] = (uint8_t)(udp_len & 0xFF);
  }

  /* ---- DNS payload: splice the fuzz bytes verbatim ----
   * dns_in[0..11] is the 12-byte DNS header (tr_id, flags, counts) and
   * dns_in[12..] is the question section.  We keep the mapping identical to the
   * reference harness's payload handling: raw fuzz bytes, no re-encoding.
   * To bias toward the H2 query branch without clamping, we only override the
   * flags high byte when the fuzzer leaves it ambiguous is NOT done: we let the
   * fuzzer fully own all header bytes so it can drive either branch.
   */
  uint8_t *dns = l4 + l4_hdr_len;
  memcpy(dns, dns_in, dns_in_len);

  /* Hand the crafted packet to the real public entry point. */
  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow) {
    memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
    if (src) memset(src, 0, SIZEOF_ID_STRUCT);
    if (dst) memset(dst, 0, SIZEOF_ID_STRUCT);

    ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt,
                                  (unsigned short)total, 0, src, dst);

    /* Re-entrant / extra-packet exercise: DNS queries set check_extra_packets
     * and an extra_packets_func (search_dns_again), which re-drives
     * ndpi_search_dns on subsequent packets.  Feed the same packet again so the
     * host-name extraction loop runs through that sibling route too. */
    ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt,
                                  (unsigned short)total, 1, src, dst);

    ndpi_free_flow(ndpi_flow);
  }

  free(pkt);
  return 0;
}
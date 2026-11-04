#include "ndpi_api.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* IPv4 header = 20 bytes, UDP header = 8 bytes, DNS header = 12 bytes */
#define IP_HLEN   20
#define UDP_HLEN  8
#define DNS_HLEN  12
#define HDRS      (IP_HLEN + UDP_HLEN + DNS_HLEN)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL) return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
    if (src == NULL || dst == NULL) return 0;
  }

  /*
   * H2: drive ndpi_search_dns() host-name extraction over a DNS query.
   *
   * We build an IPv4 + UDP container ourselves (UDP -> payload_offset 0 in
   * search_valid_dns, which keeps the whole packet focused on the DNS
   * dissector and well away from the TCP dispatch path that reaches the
   * unrelated Soulseek dissector). Port 53 selects DNS. We hard-code a
   * DNS header that makes search_valid_dns return "valid query" (QR=0,
   * num_queries=1, num_answers=0, authority=0, additional=0) so that the
   * host-name extraction loop in ndpi_search_dns runs. The fuzzer owns the
   * label-length byte(s) (cl) and the name bytes following the DNS header,
   * which is exactly the attacker-controlled region whose over-read this
   * harness is probing.
   *
   * We require enough fuzz bytes to supply at least one label-length byte.
   */
  if (size < 1) return 0;

  /* name/payload region controlled by the fuzzer */
  size_t name_len = size;
  /* keep per-input work small and bounded */
  if (name_len > 1500) name_len = 1500;

  size_t total = HDRS + name_len;
  if (total < 28) return 0;              /* need valid IP+UDP minimum */
  if (total > 0xFFFF) return 0;          /* fits packetlen (u_int16) */

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (pkt == NULL) return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0]  = 0x45;                         /* version 4, IHL 5 (20 bytes) */
  pkt[1]  = 0x00;                         /* DSCP/ECN */
  pkt[2]  = (uint8_t)((total >> 8) & 0xFF); /* total length hi */
  pkt[3]  = (uint8_t)(total & 0xFF);        /* total length lo */
  pkt[4]  = 0x00; pkt[5] = 0x00;          /* id */
  pkt[6]  = 0x00; pkt[7] = 0x00;          /* flags/frag */
  pkt[8]  = 0x40;                         /* ttl */
  pkt[9]  = 17;                           /* protocol = UDP */
  pkt[10] = 0x00; pkt[11] = 0x00;         /* checksum (unchecked) */
  /* src addr 10.0.0.1 */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst addr 10.0.0.2 */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- UDP header ---- */
  size_t udp_len = UDP_HLEN + DNS_HLEN + name_len;
  /* source port 53 (DNS) */
  pkt[20] = 0x00; pkt[21] = 53;
  /* dest port 53 (DNS) */
  pkt[22] = 0x00; pkt[23] = 53;
  pkt[24] = (uint8_t)((udp_len >> 8) & 0xFF); /* length hi */
  pkt[25] = (uint8_t)(udp_len & 0xFF);        /* length lo */
  pkt[26] = 0x00; pkt[27] = 0x00;             /* checksum (unchecked) */

  /* ---- DNS header (at offset 28) ---- */
  size_t d = IP_HLEN + UDP_HLEN;          /* 28 */
  /* transaction id */
  pkt[d + 0]  = 0x12; pkt[d + 1] = 0x34;
  /* flags: 0x0000 -> QUERY (FLAGS_MASK path => is_query = 1) */
  pkt[d + 2]  = 0x00; pkt[d + 3] = 0x00;
  /* num_queries = 1 */
  pkt[d + 4]  = 0x00; pkt[d + 5] = 0x01;
  /* num_answers = 0 */
  pkt[d + 6]  = 0x00; pkt[d + 7] = 0x00;
  /* authority_rrs = 0 */
  pkt[d + 8]  = 0x00; pkt[d + 9] = 0x00;
  /* additional_rrs = 0 */
  pkt[d + 10] = 0x00; pkt[d + 11] = 0x00;

  /* ---- DNS question name + payload: fully fuzzer-controlled ---- */
  /* Copy the fuzz bytes verbatim into the name region. These bytes are the
   * label-length byte(s) (cl) and label contents that ndpi_search_dns walks,
   * plus whatever trailing bytes search_valid_dns steps through to find the
   * '\0' terminator before calling get16(). We deliberately do NOT clamp or
   * sanitise cl / terminator placement -- that is the field under test. */
  memcpy(pkt + HDRS, data, name_len);

  /* ---- drive the real public API ---- */
  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow == NULL) { free(pkt); return 0; }
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt,
                                (unsigned short)total, 0, src, dst);

  ndpi_free_flow(ndpi_flow);
  free(pkt);
  return 0;
}
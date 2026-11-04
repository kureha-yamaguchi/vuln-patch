#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * H8: ndpi_search_bittorrent  (BitTorrent uTP over UDP)
 *
 * Root cause under study: a dissector reached through the TCP/UDP
 * callback table reads fixed packet offsets while trusting a minimum
 * payload length that a crafted packet need not satisfy. For
 * ndpi_search_bittorrent the UDP uTP branch reads payload[0],[1],
 * [12..15] (a 4-byte window read), [17] and [18] guarded only by a
 * `payload_packet_len >= 23` gate, and is_utp_pkt() performs further
 * offset reads.
 *
 * Route taken (new, not used by earlier harnesses in the set):
 *   - build an IPv4 + UDP container in the harness
 *   - force protocol = 17 (UDP) and both ports > 1024 (high ports)
 *     so ndpi_search_bittorrent takes the UDP uTP path rather than
 *     being excluded or going down the DNS route taken by the anchor
 *   - keep total length / UDP payload small (~17-22 bytes) so the
 *     fixed-offset reads approach / exceed the real buffer end
 *   - drive the bittorrent dissector through ndpi_detection_process_packet
 *     and additionally call the sibling public entry points
 *     ndpi_detection_giveup() (not yet the primary route here) so
 *     the uTP state is walked again on the fixed build.
 *
 * The fuzzer owns the UDP payload bytes (v0/v1 branch selection) and
 * the UDP header / IP total length fields are carved from the fuzz
 * bytes too, so libFuzzer sees the whole range and is not clamped to
 * "safe" values.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

#define IP_HDR_LEN  20
#define UDP_HDR_LEN 8

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /* Need some bytes to drive both the header carving and the payload. */
  if (size < 4)
    return 0;

  /*
   * Carve controlling fields from the first few fuzz bytes:
   *  - sport/dport: forced into the high-port range (>1024) required by
   *    the uTP branch, but still fuzzer-influenced across that range.
   * The remaining fuzz bytes become the UDP payload (uTP body), which
   * selects the v0/v1 branch and feeds the fixed-offset reads.
   */
  uint16_t sport = (uint16_t)(1025 + (data[0] | (data[1] << 8)) % 60000);
  uint16_t dport = (uint16_t)(1025 + (data[2] | (data[3] << 8)) % 60000);

  const uint8_t *fuzz_payload = data + 4;
  size_t fuzz_payload_len = size - 4;

  /* Cap payload so per-input work stays small and offsets stay near end. */
  if (fuzz_payload_len > 64)
    fuzz_payload_len = 64;

  size_t total_len = IP_HDR_LEN + UDP_HDR_LEN + fuzz_payload_len;
  if (total_len > 0xFFFF)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(total_len);
  if (!pkt)
    return 0;
  memset(pkt, 0, total_len);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                      /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                      /* DSCP/ECN */
  pkt[2] = (uint8_t)((total_len >> 8) & 0xFF);  /* total length hi */
  pkt[3] = (uint8_t)(total_len & 0xFF);         /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;       /* identification */
  pkt[6] = 0x00; pkt[7] = 0x00;       /* flags / fragment offset */
  pkt[8] = 0x40;                      /* TTL */
  pkt[9] = 17;                        /* protocol = UDP */
  pkt[10] = 0x00; pkt[11] = 0x00;     /* header checksum (unchecked) */
  /* src addr 10.0.0.1 */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst addr 10.0.0.2 */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- UDP header ---- */
  uint16_t udp_len = (uint16_t)(UDP_HDR_LEN + fuzz_payload_len);
  pkt[20] = (uint8_t)((sport >> 8) & 0xFF);
  pkt[21] = (uint8_t)(sport & 0xFF);
  pkt[22] = (uint8_t)((dport >> 8) & 0xFF);
  pkt[23] = (uint8_t)(dport & 0xFF);
  pkt[24] = (uint8_t)((udp_len >> 8) & 0xFF);
  pkt[25] = (uint8_t)(udp_len & 0xFF);
  pkt[26] = 0x00; pkt[27] = 0x00;     /* UDP checksum (unchecked) */

  /* ---- UDP payload: fuzzer-owned uTP body ---- */
  if (fuzz_payload_len > 0)
    memcpy(pkt + IP_HDR_LEN + UDP_HDR_LEN, fuzz_payload, fuzz_payload_len);

  /* Fresh flow per input. */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!flow) {
    free(pkt);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* Primary route: drive the uTP bittorrent dissector. */
  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                (unsigned short)total_len, 0, src, dst);

  /*
   * Exercise a sibling public entry point on the same walked state so
   * the whole harness runs on the fixed build and explores further:
   * giveup re-evaluates guessed protocols for the flow.
   */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
  }

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
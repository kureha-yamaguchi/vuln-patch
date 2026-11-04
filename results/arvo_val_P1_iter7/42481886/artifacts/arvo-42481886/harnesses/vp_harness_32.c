#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/*
 * H5: ndpi_search_bgp — BGP over TCP (port 179).
 *
 * Route: build an IPv4 + TCP container in the harness, set a TCP port to 179
 * and start the TCP payload with the 16-byte 0xFF BGP marker so that the
 * check_ndpi_tcp_flow_func callback table routes the flow into ndpi_search_bgp.
 *
 * ndpi_search_bgp trusts fixed offsets: it reads payload[18], a 16-bit length
 * at offset 16 and 64-bit markers at offsets 0 and 8 under only a
 * "payload_packet_len > 18" gate. The point of this harness is to drive those
 * trusted-offset reads with payload lengths right at the boundary (19..24
 * bytes), so the fuzzer can vary length/marker and probe whether any read runs
 * past the heap-allocated packet copy.
 *
 * No oracle here: we simply let the real library run and let the sanitizer
 * judge memory safety. We do NOT interpret a BGP protocol label as a bug.
 */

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
    if (src == NULL || dst == NULL)
      return 0;
  }

  /* Header sizes */
  const size_t ip_hdr_len  = 20;
  const size_t tcp_hdr_len = 20;
  const size_t hdr_len     = ip_hdr_len + tcp_hdr_len;

  /* Need at least a little fuzz input to carve controlling fields. */
  if (size < 4)
    return 0;

  /*
   * Carve the BGP TCP payload length from the first fuzz byte, mapped into a
   * window around the dissector's boundary (19..26 bytes). This is the
   * controlling field (payload_packet_len) for the trusted-offset reads in
   * ndpi_search_bgp — give the fuzzer the whole range, do not clamp to "safe".
   */
  unsigned payload_len = 19 + (data[0] % 8); /* 19..26 */

  /* The 19th byte (offset 18) must be < 5 to enter the BGP branch; carve it. */
  uint8_t b18 = data[1];

  size_t total = hdr_len + payload_len;
  uint8_t *pkt = (uint8_t *)malloc(total);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header (20 bytes) ---- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                 /* TOS */
  pkt[2] = (uint8_t)(total >> 8);/* total length hi */
  pkt[3] = (uint8_t)(total & 0xff);/* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;  /* id */
  pkt[6] = 0x40; pkt[7] = 0x00;  /* flags/frag (DF) */
  pkt[8] = 0x40;                 /* TTL */
  pkt[9] = 6;                    /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;/* checksum (ignored) */
  /* src ip */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst ip */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header (20 bytes), starts at offset 20 ---- */
  /* destination port 179 (BGP) in network byte order */
  pkt[20] = 0xC0; pkt[21] = 0x00;        /* source port 49152 */
  pkt[22] = 0x00; pkt[23] = 179;         /* dest port 179 */
  /* sequence number (carve a couple of bytes so flows differ) */
  pkt[24] = data[2]; pkt[25] = data[3]; pkt[26] = 0x00; pkt[27] = 0x00;
  /* ack number */
  pkt[28] = 0x00; pkt[29] = 0x00; pkt[30] = 0x00; pkt[31] = 0x00;
  pkt[32] = 0x50;                        /* data offset = 5 (20 bytes), no flags hi */
  pkt[33] = 0x18;                        /* flags: PSH+ACK */
  pkt[34] = 0xff; pkt[35] = 0xff;        /* window */
  pkt[36] = 0x00; pkt[37] = 0x00;        /* checksum */
  pkt[38] = 0x00; pkt[39] = 0x00;        /* urgent ptr */

  /* ---- TCP payload (BGP) at offset hdr_len ---- */
  uint8_t *pl = pkt + hdr_len;

  /* 16-byte 0xFF marker (offsets 0..15) */
  for (size_t i = 0; i < 16 && i < payload_len; i++)
    pl[i] = 0xff;

  /*
   * Bytes 16..17 = BGP length field (16-bit, big-endian). Carve from fuzz
   * bytes when available so the fuzzer can steer the
   * ntohs(get_u_int16_t(payload,16)) <= payload_packet_len comparison.
   */
  if (payload_len > 16) {
    uint8_t lhi = (size > 4) ? data[4 % size] : (uint8_t)(payload_len >> 8);
    uint8_t llo = (size > 5) ? data[5 % size] : (uint8_t)(payload_len & 0xff);
    pl[16] = lhi;
    if (payload_len > 17)
      pl[17] = llo;
  }

  /* Byte 18 = BGP type (must be < 5 to take the branch). */
  if (payload_len > 18)
    pl[18] = b18;

  /* Fill any remaining payload bytes from the fuzz input for variety. */
  for (size_t i = 19; i < payload_len; i++) {
    size_t di = 6 + (i - 19);
    pl[i] = (di < size) ? data[di] : (uint8_t)i;
  }

  /* Fresh flow per input; the library owns nothing of pkt. */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* Drive the real public API into the region (check_ndpi_tcp_flow_func ->
     callback table -> ndpi_search_bgp). */
  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                (unsigned short)total, 0, src, dst);

  /* NEW ROUTE: run the giveup path too, exercising ndpi_detection_giveup's
     guessing / category-fill logic on this same flow state — a call path the
     generic reference harness does not take. This keeps the whole harness
     running on the fixed build and lets the fuzzer explore further. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, flow, 1 /* enable_guess */, &guessed);
  }

  ndpi_free_flow(flow);
  free(pkt);

  return 0;
}
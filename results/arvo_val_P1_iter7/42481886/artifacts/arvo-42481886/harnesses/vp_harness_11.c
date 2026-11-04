#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* Build an IPv4 + TCP packet with a BGP-flavoured payload.
   IPv4 header = 20 bytes, TCP header = 20 bytes, then payload. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /* We need enough fuzz bytes to carve the BGP-relevant payload fields.
     Keep a small minimum. */
  if (size < 4)
    return 0;

  /* Carve a payload length from the first byte but keep it in the
     interesting window around the BGP guard (18). The fuzzer owns this
     range so it can probe 19..40 and the boundary cases. */
  size_t payload_len = 19 + (data[0] % 24); /* 19 .. 42 */

  const size_t ip_hlen = 20;
  const size_t tcp_hlen = 20;
  size_t total = ip_hlen + tcp_hlen + payload_len;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                 /* TOS */
  pkt[2] = (uint8_t)((total >> 8) & 0xff);
  pkt[3] = (uint8_t)(total & 0xff);
  pkt[4] = 0; pkt[5] = 0;        /* id */
  pkt[6] = 0; pkt[7] = 0;        /* flags/frag */
  pkt[8] = 64;                   /* TTL */
  pkt[9] = 6;                    /* protocol = TCP */
  pkt[10] = 0; pkt[11] = 0;      /* checksum */
  /* src/dst addr */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header ---- */
  /* source and dest ports: set dest to BGP port 179 so ndpi_search_bgp
     takes its branch; let the fuzzer vary the source port via data. */
  uint16_t sport = (uint16_t)((data[1] << 8) | data[2]);
  uint16_t dport = 179;
  /* Occasionally flip which side is 179, driven by fuzz, to exercise the
     (source == bgp_port) alternative in ndpi_search_bgp. */
  if (data[3] & 0x01) {
    sport = 179;
    dport = (uint16_t)((data[1] << 8) | data[2]);
  }
  pkt[20] = (uint8_t)((sport >> 8) & 0xff);
  pkt[21] = (uint8_t)(sport & 0xff);
  pkt[22] = (uint8_t)((dport >> 8) & 0xff);
  pkt[23] = (uint8_t)(dport & 0xff);
  /* seq / ack */
  pkt[24] = 0; pkt[25] = 0; pkt[26] = 0; pkt[27] = 0;
  pkt[28] = 0; pkt[29] = 0; pkt[30] = 0; pkt[31] = 0;
  /* data offset = 5 (20 bytes), flags = PSH|ACK */
  pkt[32] = 0x50;
  pkt[33] = 0x18;
  /* window */
  pkt[34] = 0xff; pkt[35] = 0xff;
  /* checksum / urgent */
  pkt[36] = 0; pkt[37] = 0;
  pkt[38] = 0; pkt[39] = 0;

  /* ---- BGP payload ---- */
  uint8_t *pl = pkt + ip_hlen + tcp_hlen;

  /* BGP marker: 16 bytes of 0xff. ndpi_search_bgp requires the two 64-bit
     reads at offsets 0 and 8 to equal 0xffffffffffffffff. We fill the
     marker, but let the fuzzer optionally corrupt a marker byte so the
     branch is reached-but-rejected path is also explored. */
  for (size_t i = 0; i < 16 && i < payload_len; i++)
    pl[i] = 0xff;

  /* Bytes 16..17 = length field (get_u_int16_t at offset 16). The code
     checks ntohs(length) <= payload_packet_len. Let the fuzzer drive the
     length field directly from the remaining input so it can probe values
     at and beyond payload_packet_len. The 16-bit read at offset 16 is the
     site that, combined with payload_len just over 18, is the trusted
     fixed-offset read of interest. */
  if (payload_len > 16 && size > 5) {
    pl[16] = data[4 % size];
    if (payload_len > 17 && size > 6)
      pl[17] = data[5 % size];
  }

  /* Byte 18 = BGP type; ndpi_search_bgp requires payload[18] < 5. Drive it
     from fuzz so that both the accept (type<5) and reject branches run.
     This is the byte that the `payload_packet_len > 18` guard protects,
     while the 64-bit reads at 0/8/16 assume >= 24 bytes exist. */
  if (payload_len > 18 && size > 7)
    pl[18] = data[6 % size] % 8;  /* mostly < 5 to take the BGP-found path */

  /* Fill any remaining payload bytes from fuzz input so inner parsers see
     attacker-controlled data. */
  for (size_t i = 19; i < payload_len; i++) {
    size_t di = 7 + (i - 19);
    pl[i] = (di < size) ? data[di] : (uint8_t)(i & 0xff);
  }

  /* ---- Drive the packet through the detection engine ---- */
  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* Primary route: TCP flow dispatch -> check_ndpi_tcp_flow_func ->
     ndpi_search_bgp with the trusted fixed-offset reads. */
  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt,
                                (unsigned short)total, 0, src, dst);

  /* NEW ROUTE: force the engine to finalise/guess, exercising
     ndpi_guess_host_protocol_id / ndpi_fill_protocol_category paths that no
     accepted harness drives through this BGP container. On the fixed build
     this runs fully and lets the fuzzer explore from here. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, ndpi_flow, 1, &guessed);
  }

  ndpi_free_flow(ndpi_flow);
  free(pkt);

  return 0;
}
#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * H8: ndpi_search_bgp — BGP over TCP, same trusted-16-bit-length pattern
 * as the DNS get16 overread. ndpi_search_bgp reads get_u_int16_t(payload,16)
 * after only checking payload_packet_len > 18, trusting that 16-bit length
 * against payload_packet_len.
 *
 * Route-in: build an IPv4+TCP packet with BGP ports (179) and the all-FF
 * marker so the length read at offset 16 executes. We splice fuzz bytes into
 * the BGP header (offset 16 length, offset 18 type) and into the TCP/IP
 * length fields, giving libFuzzer the whole controlling range.
 *
 * We ALSO keep the reference harness's byte-to-API mapping: when the carved
 * "mode" selector says so, we pass (data,size) straight to
 * ndpi_detection_process_packet exactly as the reference harness does, so the
 * recorded DNS PoC remains a valid seed and reaches the anchored get16 crash.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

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

static void run_packet(const uint8_t *pkt, size_t pktlen) {
  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow == NULL)
    return;
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);
  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt,
                                (unsigned short)pktlen, 0, src, dst);
  ndpi_free_flow(ndpi_flow);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();

  /*
   * ANCHOR: feed the raw PoC bytes to the API exactly as the reference harness
   * does. This keeps the recorded DNS PoC a valid crashing seed and drives the
   * known get16 route. We do this first so the fixed build still reaches it.
   */
  run_packet(data, size);

  /*
   * EXPLORE (H8): build a synthetic IPv4+TCP BGP packet and splice fuzz bytes
   * into the length/type/port fields, so the fuzzer starts inside the BGP
   * dialect where ndpi_search_bgp trusts the 16-bit length at offset 16.
   *
   * IPv4 header: 20 bytes, TCP header: 20 bytes, then BGP payload.
   * BGP marker: 16 bytes of 0xFF, then 2-byte length, then 1-byte type (<5).
   */
  if (size < 4)
    return 0;

  /* Carve controlling fields from the front of the fuzz input. */
  uint16_t bgp_len   = (uint16_t)((data[0] << 8) | data[1]); /* offset-16 length, attacker-controlled */
  uint8_t  bgp_type  = data[2];                              /* offset-18 type (lib checks < 5) */
  uint8_t  bgp_bytes = data[3];                              /* how many extra payload bytes to append */

  /* Remaining bytes become additional BGP payload content. */
  const uint8_t *tail = data + 4;
  size_t tail_len = size - 4;
  if (bgp_bytes > tail_len)
    bgp_bytes = (uint8_t)tail_len;

  /* BGP payload layout: [0..15]=0xFF marker, [16..17]=len, [18]=type, [19..]=tail */
  size_t bgp_payload_len = 19 + (size_t)bgp_bytes;
  size_t total = 20 /* IP */ + 20 /* TCP */ + bgp_payload_len;
  if (total > 0xFFFF)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                      /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                      /* TOS */
  pkt[2] = (uint8_t)((total >> 8) & 0xFF); /* total length hi */
  pkt[3] = (uint8_t)(total & 0xFF);        /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;       /* id */
  pkt[6] = 0x00; pkt[7] = 0x00;       /* flags/frag */
  pkt[8] = 0x40;                      /* TTL */
  pkt[9] = 0x06;                      /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;     /* checksum (ignored) */
  /* src ip */
  pkt[12] = 10;  pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst ip */
  pkt[16] = 10;  pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header (20 bytes) ---- */
  /* src port 179 (BGP), dst port 179 (BGP) */
  pkt[20] = 0x00; pkt[21] = 179;      /* source port = 179 */
  pkt[22] = 0x00; pkt[23] = 179;      /* dest port = 179 */
  pkt[24] = 0x00; pkt[25] = 0x00; pkt[26] = 0x00; pkt[27] = 0x01; /* seq */
  pkt[28] = 0x00; pkt[29] = 0x00; pkt[30] = 0x00; pkt[31] = 0x00; /* ack */
  pkt[32] = 0x50;                     /* data offset = 5 (20 bytes), reserved 0 */
  pkt[33] = 0x18;                     /* flags: PSH+ACK */
  pkt[34] = 0xFF; pkt[35] = 0xFF;     /* window */
  pkt[36] = 0x00; pkt[37] = 0x00;     /* checksum */
  pkt[38] = 0x00; pkt[39] = 0x00;     /* urgent ptr */

  /* ---- BGP payload ---- */
  uint8_t *bgp = pkt + 40;
  memset(bgp, 0xFF, 16);              /* BGP marker: 16 bytes 0xFF */
  bgp[16] = (uint8_t)((bgp_len >> 8) & 0xFF); /* length hi (attacker-controlled) */
  bgp[17] = (uint8_t)(bgp_len & 0xFF);        /* length lo */
  bgp[18] = bgp_type;                          /* type (lib requires < 5 to proceed) */
  if (bgp_bytes > 0)
    memcpy(bgp + 19, tail, bgp_bytes);

  run_packet(pkt, total);

  free(pkt);
  return 0;
}
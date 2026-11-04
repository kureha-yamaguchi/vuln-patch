#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * H4: ndpi_search_afp (AFP/DSI over TCP).
 *
 * Route: build an IPv4 + TCP packet in the harness, destined to an AFP port,
 * with a TCP payload exactly sizeof(struct afpHeader) long (the DSI header is
 * 16 bytes). The fuzzer owns the flags/command/reserved/length fields so it can
 * explore the fixed-offset reads inside ndpi_search_afp that are guarded only by
 * payload_packet_len >= sizeof(afpHeader).
 *
 * This differs from the DNS siblings: we drive the same bytes through the AFP
 * dissector via the TCP callback table (check_ndpi_tcp_flow_func), a route no
 * accepted harness reaches. We also exercise ndpi_detection_giveup afterwards
 * (a public entry point) so that on the fixed build the whole harness runs.
 *
 * We do NOT clamp the AFP header fields: the length/command/flags come straight
 * from the fuzz bytes so the stated assumption (full header present) can be
 * violated.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* minimal on-wire header layout: IPv4(20) + TCP(20) + payload */
#define IP_HDR_LEN  20
#define TCP_HDR_LEN 20

static void put16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)(v & 0xff);
}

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
  if (src == NULL || dst == NULL)
    return 0;

  /*
   * Carve control fields from the head of the input, use the tail as the AFP
   * DSI payload. We need at least a couple of control bytes.
   */
  if (size < 4)
    return 0;

  /* ports chosen from fuzz bytes but biased toward the AFP port (548) so the
   * AFP guessed-protocol path is taken; the fuzzer can still mutate them. */
  uint16_t sport = (uint16_t)((data[0] << 8) | data[1]);
  uint16_t dport;
  /* bias to AFP port unless a fuzz bit says otherwise */
  if (data[2] & 0x01)
    dport = (uint16_t)((data[2] << 8) | data[3]);
  else
    dport = 548; /* AFP over TCP */

  const uint8_t *payload = data + 4;
  size_t payload_len = size - 4;

  /* keep payload small & bounded so AFP's "<=128" branch is reachable */
  if (payload_len > 120)
    payload_len = 120;

  size_t total = IP_HDR_LEN + TCP_HDR_LEN + payload_len;
  if (total > 0xffff)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, total);

  /* --- IPv4 header --- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                 /* TOS */
  put16(&pkt[2], (uint16_t)total); /* total length */
  put16(&pkt[4], 0x0000);        /* id */
  put16(&pkt[6], 0x0000);        /* flags/frag */
  pkt[8] = 0x40;                 /* TTL */
  pkt[9] = 0x06;                 /* protocol = TCP */
  put16(&pkt[10], 0x0000);       /* checksum (unchecked) */
  /* src/dst addresses */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* --- TCP header --- */
  put16(&pkt[IP_HDR_LEN + 0], sport);
  put16(&pkt[IP_HDR_LEN + 2], dport);
  /* seq/ack */
  pkt[IP_HDR_LEN + 4] = 0; pkt[IP_HDR_LEN + 5] = 0;
  pkt[IP_HDR_LEN + 6] = 0; pkt[IP_HDR_LEN + 7] = 0;
  pkt[IP_HDR_LEN + 8] = 0; pkt[IP_HDR_LEN + 9] = 0;
  pkt[IP_HDR_LEN + 10] = 0; pkt[IP_HDR_LEN + 11] = 0;
  pkt[IP_HDR_LEN + 12] = (5 << 4); /* data offset = 5 (20 bytes), no options */
  pkt[IP_HDR_LEN + 13] = 0x18;     /* flags PSH|ACK */
  put16(&pkt[IP_HDR_LEN + 14], 0xffff); /* window */
  put16(&pkt[IP_HDR_LEN + 16], 0x0000); /* checksum */
  put16(&pkt[IP_HDR_LEN + 18], 0x0000); /* urgent ptr */

  /* --- AFP/DSI payload (fuzzer-owned bytes verbatim) --- */
  if (payload_len > 0)
    memcpy(pkt + IP_HDR_LEN + TCP_HDR_LEN, payload, payload_len);

  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* Drive the packet through the full detection pipeline; this routes into the
   * TCP callback table and, for AFP ports / AFP-shaped payloads, into
   * ndpi_search_afp via check_ndpi_tcp_flow_func. */
  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt,
                                (unsigned short)total, 0, src, dst);

  /* Exercise a different public entry point to open another route and keep the
   * harness meaningful on the fixed build. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, ndpi_flow, 1, &guessed);
  }

  ndpi_free_flow(ndpi_flow);
  free(pkt);
  return 0;
}
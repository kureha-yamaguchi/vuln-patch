#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

/* AMQP header layout as used by ndpi_search_amqp:
 *   struct amqp_header { u_int8_t ptype; u_int16_t channel; u_int32_t length;
 *                        u_int16_t class_id; u_int16_t method; ... }
 * We only need its size and the controlling fields; the library owns the real
 * struct. Observationally sizeof(struct amqp_header) is small (~11-12 bytes).
 * We give the fuzzer the whole header range and build a packet whose TCP
 * payload is just over that so the fixed-offset class_id/method reads sit at
 * the edge of the allocation. */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* Minimal IPv4 header (20 bytes, no options). */
static void build_ipv4(uint8_t *p, uint16_t total_len, uint8_t proto) {
  p[0]  = 0x45;              /* version 4, IHL 5 */
  p[1]  = 0x00;              /* DSCP/ECN */
  p[2]  = (total_len >> 8) & 0xff;
  p[3]  = total_len & 0xff;  /* total length */
  p[4]  = 0x00; p[5] = 0x00; /* id */
  p[6]  = 0x40; p[7] = 0x00; /* flags/frag */
  p[8]  = 0x40;              /* ttl */
  p[9]  = proto;             /* protocol (6 = TCP) */
  p[10] = 0x00; p[11] = 0x00;/* checksum (ignored) */
  /* src/dst addresses */
  p[12] = 10; p[13] = 0; p[14] = 0; p[15] = 1;
  p[16] = 10; p[17] = 0; p[18] = 0; p[19] = 2;
}

/* Minimal TCP header (20 bytes, no options). */
static void build_tcp(uint8_t *p, uint16_t sport, uint16_t dport) {
  p[0]  = (sport >> 8) & 0xff; p[1] = sport & 0xff;
  p[2]  = (dport >> 8) & 0xff; p[3] = dport & 0xff;
  p[4]  = 0; p[5] = 0; p[6] = 0; p[7] = 0;   /* seq */
  p[8]  = 0; p[9] = 0; p[10] = 0; p[11] = 0; /* ack */
  p[12] = 0x50;             /* data offset = 5 (20 bytes), no flags here */
  p[13] = 0x18;             /* PSH|ACK */
  p[14] = 0xff; p[15] = 0xff;/* window */
  p[16] = 0; p[17] = 0;     /* checksum */
  p[18] = 0; p[19] = 0;     /* urgent ptr */
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL) return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }
  if (src == NULL || dst == NULL) return 0;

  /* We need enough fuzz bytes to fill an AMQP header worth of payload.
   * Reserve a few controlling bytes, then the rest becomes the AMQP body. */
  if (size < 4) return 0;

  /* Controlling fields carved explicitly and given the full range:
   *   ctl0 selects port orientation (amqp dest vs source)
   *   ctl1 selects how many extra payload bytes beyond the minimum (0..3),
   *        so the fixed-offset header reads can straddle the allocation end.
   * The remaining bytes are the AMQP payload, fuzzer-owned (ptype/length/
   * class_id/method live here). We do NOT clamp them to "valid" AMQP values. */
  uint8_t ctl0 = data[0];
  uint8_t ctl1 = data[1];
  const uint8_t *body = data + 2;
  size_t body_avail = size - 2;

  /* Target payload length: just over sizeof(struct amqp_header).
   * We cannot name sizeof(struct amqp_header) directly (opaque here), so we
   * build a payload sized from the fuzzer's own body length but keep it small
   * so the dissector's `payload_packet_len > sizeof(amqp_header)` gate is only
   * barely satisfied -- that is exactly the "short payload reaches fixed-offset
   * reads" condition H6 names. A 12..16 byte body spans the header boundary. */
  size_t payload_len = body_avail;
  if (payload_len > 64) payload_len = 64;   /* keep per-input work small */
  /* Bias toward the dangerous small range near the header size. */
  if (payload_len >= 16) {
    /* carve to 12 + (ctl1 & 3): 12..15, straddling the header edge */
    payload_len = 12 + (ctl1 & 0x03);
  }
  if (payload_len == 0) return 0;

  const uint16_t ihl = 20, thl = 20;
  uint16_t total_len = (uint16_t)(ihl + thl + payload_len);

  /* Allocate the packet buffer to EXACTLY total_len so ASan can see any
   * over-read of the AMQP header fixed offsets beyond the payload. */
  uint8_t *pkt = (uint8_t *)malloc(total_len);
  if (pkt == NULL) return 0;

  build_ipv4(pkt, total_len, 6 /* TCP */);

  /* AMQP well-known port 5672. Steer both orientations with ctl0 but always
   * keep AMQP as the target port so the guessed protocol locks onto AMQP and
   * the dissector dispatch doesn't wander through unrelated TCP dissectors. */
  uint16_t amqp_port = 5672;
  uint16_t other_port = 40000;
  if (ctl0 & 1)
    build_tcp(pkt + ihl, other_port, amqp_port); /* dest = AMQP */
  else
    build_tcp(pkt + ihl, amqp_port, other_port); /* src  = AMQP */

  /* Copy fuzzer-owned AMQP body into the TCP payload region. */
  uint8_t *pl = pkt + ihl + thl;
  size_t copy = payload_len;
  if (copy > body_avail) copy = body_avail;
  if (copy) memcpy(pl, body, copy);
  if (copy < payload_len) memset(pl + copy, 0, payload_len - copy);

  /* Make the AMQP branch reachable: ptype must be <= 3. Give the fuzzer the
   * low two bits so it still explores ptype values but lands in-branch often.
   * We do NOT force the length/class_id/method -- those drive the fixed-offset
   * reads H6 is about, and we want the fuzzer to vary them freely. */
  pl[0] = (uint8_t)(body_avail ? (body[0] & 0x03) : 0);

  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow == NULL) { free(pkt); return 0; }
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* Drive the real public API: this dispatches through
   * check_ndpi_tcp_flow_func into ndpi_search_amqp with a payload that only
   * just exceeds sizeof(struct amqp_header), so the fixed-offset class_id /
   * method reads sit at the allocation edge -- the H6 assumption violation. */
  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt, total_len,
                                0, src, dst);

  /* Exercise an additional public entry not used by the base harness: ask the
   * library to give a verdict / guess on the same flow state. This opens a new
   * route (ndpi_detection_giveup -> ndpi_guess_host_protocol_id etc.) over the
   * AMQP-driven flow rather than the DNS one. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, ndpi_flow, 1, &guessed);
  }

  ndpi_free_flow(ndpi_flow);
  free(pkt);
  return 0;
}
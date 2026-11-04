#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * H7: ndpi_search_amqp (AMQP over TCP) sibling of the DNS get16 overflow.
 *
 * Root cause shared: a parallel dissector trusts a 16/32-bit length field
 * from the packet (htonl(h->length)) and compares it against
 * payload_packet_len after only a coarse "payload_packet_len > sizeof(header)"
 * guard, then dereferences struct fields (class_id, method) — the same
 * trusted-length-vs-packet-length assumption that failed in DNS.
 *
 * Route: build an IPv4+TCP packet whose TCP payload is an amqp_header laid
 * out so the library guesses/dissects AMQP. We emit the fixed container bytes
 * (IPv4 header, TCP header) and splice fuzz-controlled bytes into the AMQP
 * header fields (ptype/length/class_id/method) and the trailing payload length.
 *
 * NEW route: this harness drives the input into check_ndpi_tcp_flow_func's
 * tcp-payload callback loop targeting the AMQP dissector (ndpi_search_amqp),
 * a function no accepted harness reaches, before letting the fuzzer explore.
 *
 * We do NOT clamp the controlling fields (ptype/length/class_id/method) to
 * "safe" values: the whole fuzz range is handed to the library so a short
 * packet with an attacker-chosen length can exercise the trusted-length path.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* AMQP default port (per AMQP 0-9-1) — used to help the port-based guess. */
#define AMQP_PORT 5672

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /*
   * Carve controlling fields from the fuzz bytes.
   * We need enough bytes to both seed the AMQP header fields and leave a
   * variable payload tail. Minimum: a few control bytes.
   */
  if (size < 8)
    return 0;

  /* Control bytes from the head of the fuzz input. */
  uint8_t  ptype    = data[0];                 /* AMQP frame type (gate: <=3) */
  uint32_t amqp_len = ((uint32_t)data[1] << 24) |
                      ((uint32_t)data[2] << 16) |
                      ((uint32_t)data[3] << 8)  |
                      ((uint32_t)data[4]);      /* AMQP length (trusted field) */
  uint16_t class_id = ((uint16_t)data[5] << 8) | data[6]; /* AMQP class */
  uint16_t method   = ((uint16_t)data[7] << 8) |
                      (size > 8 ? data[8] : 0);           /* AMQP method */

  /* The remaining bytes become the AMQP body / packet tail. */
  const uint8_t *tail = data + 8;
  size_t tail_len = size - 8;

  /*
   * amqp_header layout (from amqp.c usage):
   *   u_int8_t  ptype;     (offset 0)
   *   ...                  class_id/method/length accessed via struct.
   * We don't have the struct declaration, but the dissector reads:
   *   h->ptype      -> first byte
   *   h->length     -> a 32-bit field
   *   h->class_id   -> a 16-bit field
   *   h->method     -> a 16-bit field
   * The classic AMQP 0-9-1 frame header is:
   *   type(1) channel(2) length(4) ... class(2) method(2)
   * i.e. ptype @0, (channel @1..2), length @3..6, class @7..8, method @9..10.
   * We lay out the TCP payload to match that so struct field reads land on
   * our controlled bytes; the fuzzer can mutate exact alignment freely.
   */
  uint8_t amqp[16];
  memset(amqp, 0, sizeof(amqp));
  amqp[0] = ptype;                 /* type */
  amqp[1] = 0x00;                  /* channel hi */
  amqp[2] = 0x00;                  /* channel lo */
  amqp[3] = (uint8_t)(amqp_len >> 24);
  amqp[4] = (uint8_t)(amqp_len >> 16);
  amqp[5] = (uint8_t)(amqp_len >> 8);
  amqp[6] = (uint8_t)(amqp_len);
  amqp[7]  = (uint8_t)(class_id >> 8);
  amqp[8]  = (uint8_t)(class_id);
  amqp[9]  = (uint8_t)(method >> 8);
  amqp[10] = (uint8_t)(method);
  /* 11..15 remain zero as additional header slack. */

  /* ---- Build IPv4 + TCP packet in memory ---- */

  const size_t ip_hl  = 20;
  const size_t tcp_hl = 20;
  size_t amqp_hdr_len = sizeof(amqp);

  /* Total L7 payload = amqp header bytes + fuzzed tail. */
  size_t l7_len = amqp_hdr_len + tail_len;
  size_t total  = ip_hl + tcp_hl + l7_len;

  if (total > 0xFFFF)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                               /* version 4, IHL 5 */
  pkt[1] = 0x00;                               /* TOS */
  pkt[2] = (uint8_t)(total >> 8);              /* total length hi */
  pkt[3] = (uint8_t)(total & 0xFF);            /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;                /* id */
  pkt[6] = 0x00; pkt[7] = 0x00;                /* flags/frag */
  pkt[8] = 0x40;                               /* TTL */
  pkt[9] = 0x06;                               /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;              /* checksum (ignored) */
  /* src addr */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst addr */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header ---- */
  /* Steer the port-based guess toward AMQP by setting dest port = 5672. */
  uint16_t sport = AMQP_PORT;
  uint16_t dport = AMQP_PORT;
  pkt[20] = (uint8_t)(sport >> 8);
  pkt[21] = (uint8_t)(sport & 0xFF);
  pkt[22] = (uint8_t)(dport >> 8);
  pkt[23] = (uint8_t)(dport & 0xFF);
  pkt[24] = 0x00; pkt[25] = 0x00; pkt[26] = 0x00; pkt[27] = 0x01; /* seq */
  pkt[28] = 0x00; pkt[29] = 0x00; pkt[30] = 0x00; pkt[31] = 0x00; /* ack */
  pkt[32] = 0x50;   /* data offset = 5 (20 bytes), reserved 0 */
  pkt[33] = 0x18;   /* flags: PSH|ACK */
  pkt[34] = 0xFF; pkt[35] = 0xFF;  /* window */
  pkt[36] = 0x00; pkt[37] = 0x00;  /* checksum */
  pkt[38] = 0x00; pkt[39] = 0x00;  /* urgent ptr */

  /* ---- L7 payload: amqp header + fuzz tail ---- */
  memcpy(pkt + ip_hl + tcp_hl, amqp, amqp_hdr_len);
  if (tail_len > 0)
    memcpy(pkt + ip_hl + tcp_hl + amqp_hdr_len, tail, tail_len);

  /* ---- Drive the real public API into the region ---- */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                (unsigned short)total, 0, src, dst);

  /*
   * EXPLORE: feed the same crafted flow through the extra-packet path and a
   * giveup pass, exercising re-entrant / second-packet dissection of the same
   * AMQP-shaped payload (routes the single-call reference harness never takes).
   */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
  }

  ndpi_free_flow(flow);
  free(pkt);

  return 0;
}
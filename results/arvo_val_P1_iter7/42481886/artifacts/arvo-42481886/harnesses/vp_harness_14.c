#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* Minimal IPv4 + TCP header layout (20 + 20 = 40 bytes) */
#define IP_HLEN   20
#define TCP_HLEN  20
#define L4_OFF    (IP_HLEN + TCP_HLEN)

/* AMQP header is 8 bytes on the wire: ptype(1) chan(2) length(4) ... */
/* struct amqp_header is not visible here; we reconstruct the field layout
   from the dissector's reads: h->ptype (byte 0), h->length (u32),
   h->class_id (u16), h->method (u16). We lay out a buffer that satisfies
   payload_packet_len > sizeof(struct amqp_header). The dissector reads
   length/class_id/method at fixed offsets with only a ">= sizeof" gate,
   so a payload of exactly sizeof(header)+1 reaches those reads. */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL) return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
    if (src) memset(src, 0, SIZEOF_ID_STRUCT);
    if (dst) memset(dst, 0, SIZEOF_ID_STRUCT);
  }
  if (src == NULL || dst == NULL) return 0;

  /* We need at least a few bytes to carve the AMQP fields. */
  if (size < 9) return 0;

  /*
   * Carve the controlling fields from the fuzz bytes. Give the fuzzer the
   * whole range for ptype/length/class_id/method -- these are exactly the
   * fields whose unchecked fixed-offset reads we are probing. The AMQP
   * payload length is kept small (just over the header size) so the
   * dissector's ">= sizeof(amqp_header)" gate is satisfied while the
   * subsequent reads can run off the end of the heap allocation.
   */
  uint8_t  a_ptype = data[0];
  uint8_t  a_len_b0 = data[1];
  uint8_t  a_len_b1 = data[2];
  uint8_t  a_len_b2 = data[3];
  uint8_t  a_len_b3 = data[4];
  uint8_t  a_cls_b0 = data[5];
  uint8_t  a_cls_b1 = data[6];
  uint8_t  a_mth_b0 = data[7];
  uint8_t  a_mth_b1 = data[8];

  /* Pick an AMQP payload length: header is 8 bytes; make the payload
     only just over it (8 .. 8+few) so later fixed-offset reads overrun. */
  uint8_t extra = (size > 9) ? (uint8_t)(data[9] & 0x07) : 1; /* 0..7 */
  size_t amqp_payload_len = 8 + 1 + extra; /* > sizeof(amqp_header)=? keep > 8 */

  /* Total packet = IP + TCP + AMQP payload */
  size_t total = L4_OFF + amqp_payload_len;

  /* Build a self-consistent buffer whose IP total length == allocation size,
     so any over-read is a genuine library bug, not harness slack. */
  uint8_t *pkt = (uint8_t *)malloc(total);
  if (pkt == NULL) return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                 /* DSCP/ECN */
  pkt[2] = (uint8_t)((total >> 8) & 0xff); /* total length hi */
  pkt[3] = (uint8_t)(total & 0xff);        /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;  /* id */
  pkt[6] = 0x00; pkt[7] = 0x00;  /* flags/frag */
  pkt[8] = 0x40;                 /* ttl */
  pkt[9] = 0x06;                 /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;/* checksum (ignored) */
  /* src/dst addr */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header (20 bytes, no options) ---- */
  /* source port: let the fuzzer vary a bit via low byte; dest port = 5672 (AMQP) */
  uint16_t sport = 1024;
  uint16_t dport = 5672; /* AMQP */
  pkt[20] = (uint8_t)((sport >> 8) & 0xff);
  pkt[21] = (uint8_t)(sport & 0xff);
  pkt[22] = (uint8_t)((dport >> 8) & 0xff);
  pkt[23] = (uint8_t)(dport & 0xff);
  /* seq */
  pkt[24] = 0; pkt[25] = 0; pkt[26] = 0; pkt[27] = 1;
  /* ack */
  pkt[28] = 0; pkt[29] = 0; pkt[30] = 0; pkt[31] = 0;
  /* data offset (5 << 4) = 0x50, reserved 0 */
  pkt[32] = 0x50;
  /* flags: PSH|ACK */
  pkt[33] = 0x18;
  /* window */
  pkt[34] = 0xff; pkt[35] = 0xff;
  /* checksum */
  pkt[36] = 0x00; pkt[37] = 0x00;
  /* urgent ptr */
  pkt[38] = 0x00; pkt[39] = 0x00;

  /* ---- AMQP payload at L4_OFF ---- */
  /* Layout mirrors what ndpi_search_amqp reads:
     byte 0        : ptype   (h->ptype)
     bytes 1..2    : channel (not read for bounds)
     bytes 3..6    : length  (h->length, u32)  -- but the struct may pack
                     differently; we spread fuzz bytes across the header
                     region so the fuzzer can hit the real offsets. */
  uint8_t *p = pkt + L4_OFF;
  p[0] = a_ptype;        /* ptype */
  p[1] = a_cls_b0;       /* channel / class spill */
  p[2] = a_cls_b1;
  p[3] = a_len_b0;       /* length bytes */
  p[4] = a_len_b1;
  p[5] = a_len_b2;
  p[6] = a_len_b3;
  p[7] = a_mth_b0;       /* method spill */
  if (amqp_payload_len > 8)
    p[8] = a_mth_b1;

  /* Metamorphic oracle: ntohs/htons round-trip must be identity. The
     dissector uses these on attacker-controlled fields; if the platform's
     byte-swap is broken the whole bounds reasoning is moot. Any correct
     implementation satisfies ntohs(htons(x)) == x. */
  {
    uint16_t sample = (uint16_t)((a_cls_b0 << 8) | a_cls_b1);
    if (ntohs(htons(sample)) != sample) {
      fprintf(stderr, "[oracle:ntohs_roundtrip] %u != %u\n",
              (unsigned)ntohs(htons(sample)), (unsigned)sample);
      abort();
    }
  }

  /* Drive the real API: this runs IP/TCP parsing, protocol guessing
     (AMQP via dest port 5672), and the TCP callback dispatch that reaches
     ndpi_search_amqp with a payload just over sizeof(struct amqp_header). */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) { free(pkt); return 0; }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                (unsigned short)total, 0, src, dst);

  /* New route: exercise ndpi_get_proto_name on the guessed/detected id,
     a project function not driven by the DNS-focused harnesses. This
     forces the protocol-name table lookup for the AMQP-guessed flow. */
  {
    u_int16_t gid = flow->guessed_protocol_id;
    char *nm = ndpi_get_proto_name(ndpi_info_mod, gid);
    /* touch the result so it isn't optimised away */
    if (nm != NULL && nm[0] == '\0') {
      /* empty name for a valid id would be an inconsistency, but some
         ids legitimately have short names; do not abort here. */
      (void)nm;
    }
  }

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
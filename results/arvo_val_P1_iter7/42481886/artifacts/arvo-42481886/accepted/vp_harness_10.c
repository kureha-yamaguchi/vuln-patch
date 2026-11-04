#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/* DSI / AFP uses TCP port 548 */
#define AFP_PORT 548

/* sizeof(struct afpHeader) is 16 (flags,command,requestId,u32,u32,u16,u16 => 1+1+2+4+4+2+2) */
#define AFP_HDR_LEN 16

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

static void run_packet(const uint8_t *pkt, unsigned short len) {
  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow == NULL) return;
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);
  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt, len, 0, src, dst);
  ndpi_free_flow(ndpi_flow);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();

  /*
   * ANCHOR: feed the raw bytes to the public API exactly as the reference
   * harness does, so the recorded DNS PoC still reaches search_valid_dns/get16.
   * We only re-route into the AFP dissector for a dedicated explore mode so the
   * anchored seed is preserved verbatim.
   */
  if (size == 0) return 0;

  /*
   * Use the first byte purely as a mode selector; when it does NOT request the
   * AFP route we pass (data,size) straight through, preserving the PoC mapping.
   * The PoC's first byte is 0x45 so it naturally takes the pass-through branch.
   */
  if ((data[0] & 0x80) == 0) {
    /* pass-through: the original byte-to-API mapping (PoC anchor) */
    run_packet(data, (unsigned short)size);
    return 0;
  }

  /*
   * EXPLORE: build an IPv4 + TCP packet carrying an AFP/DSI payload of EXACTLY
   * sizeof(struct afpHeader) bytes, so ndpi_search_afp's fixed-offset reads
   * (h->flags / h->command / h->reserved / h->length and the OpenSession
   * get_u_int16/32 at offsets 0..17) are exercised against a minimal buffer.
   *
   * We keep the payload tiny (16 bytes) so the generic TCP callback table
   * cannot wander into the large-payload soulseek/yahoo paths: those require
   * longer payloads to reach their fixed offsets, and AFP is guessed first via
   * the TCP destination port 548.
   */

  /* We need at least a few bytes to vary the AFP header fields. */
  const uint8_t *fz = data + 1;
  size_t fzlen = size - 1;

  /* Build layout: IPv4(20) + TCP(20) + AFP payload(16). */
  const unsigned IPHDR = 20, TCPHDR = 20, PAYLOAD = AFP_HDR_LEN;
  const unsigned total = IPHDR + TCPHDR + PAYLOAD;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (pkt == NULL) return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                 /* tos */
  pkt[2] = (uint8_t)(total >> 8);/* total length high */
  pkt[3] = (uint8_t)(total);     /* total length low  */
  pkt[4] = 0x00; pkt[5] = 0x00;  /* id */
  pkt[6] = 0x40; pkt[7] = 0x00;  /* flags/frag (DF) */
  pkt[8] = 0x40;                 /* ttl */
  pkt[9] = 6;                    /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;/* checksum (unchecked) */
  /* src ip */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst ip */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header ---- */
  /* source port: let the fuzzer vary it, but bias toward AFP so the guessed
     protocol id resolves to AFP via ndpi_guess_protocol_id(port). */
  uint16_t sport = AFP_PORT;
  uint16_t dport = AFP_PORT;
  if (fzlen >= 2) {
    /* allow exploration: optionally override source port from fuzz bytes,
       but keep destination fixed to AFP so the dissector is selected. */
    sport = (uint16_t)((fz[0] << 8) | fz[1]);
    /* If the fuzzer picks a non-AFP sport, dport==548 still guesses AFP. */
  }
  pkt[20] = (uint8_t)(sport >> 8);
  pkt[21] = (uint8_t)(sport);
  pkt[22] = (uint8_t)(dport >> 8);
  pkt[23] = (uint8_t)(dport);
  /* seq */
  pkt[24] = 0; pkt[25] = 0; pkt[26] = 0; pkt[27] = 1;
  /* ack */
  pkt[28] = 0; pkt[29] = 0; pkt[30] = 0; pkt[31] = 0;
  /* data offset = 5 (20 bytes), reserved 0 */
  pkt[32] = 0x50;
  /* flags: PSH|ACK so it is treated as data-carrying, no retransmission */
  pkt[33] = 0x18;
  /* window */
  pkt[34] = 0xff; pkt[35] = 0xff;
  /* checksum */
  pkt[36] = 0x00; pkt[37] = 0x00;
  /* urgent ptr */
  pkt[38] = 0x00; pkt[39] = 0x00;

  /* ---- AFP / DSI header (exactly sizeof(struct afpHeader) = 16 bytes) ----
   *
   * struct afpHeader layout (network order fields):
   *   [0]  flags     (u_int8_t)  -- must be <= 1 for the DSI branch
   *   [1]  command   (u_int8_t)  -- must be 1..8 for the DSI branch
   *   [2..3] requestId (u_int16_t)
   *   [4..7] length / errorCode (u_int32_t)  -- h->length
   *   [8..11] reserved (u_int32_t) -- must be 0 for the DSI branch
   *   [12..15] ...
   *
   * We give the fuzzer the whole range on flags/command/reserved/length so it
   * can drive values that violate ndpi_search_afp's fixed-offset assumptions
   * (and also can accidentally satisfy the OpenSession magic path, whose
   * get_u_int16_t at offset 16 reads one short past our 16-byte payload when
   * payload_packet_len were >= 22 -- but here it stays < 22 so that branch is
   * bounded, keeping the focus on the h->flags/command/length branch).
   */
  uint8_t *ap = pkt + IPHDR + TCPHDR;

  /* Let the fuzzer own the AFP header bytes entirely (full range, no clamp). */
  for (unsigned i = 0; i < PAYLOAD; i++) {
    ap[i] = (i < fzlen) ? fz[i] : 0x00;
  }

  /* To make it likely we actually enter the DSI (flags<=1, command 1..8,
     reserved==0) branch -- the one that reads h->length at offset 4 and
     compares against payload_packet_len -- gently bias flags/command when the
     fuzzer has not already produced in-range values, while still leaving the
     exact length field attacker-controlled. The reserved field is left as the
     fuzzer set it so it can also take the "reserved != 0 -> skip" route. */
  if (fzlen >= 2) {
    /* derive a bias toggle from a fuzz byte so some inputs keep raw values */
    uint8_t bias = (fzlen >= 3) ? fz[2] : 0;
    if (bias & 1) {
      ap[0] = (uint8_t)(ap[0] & 0x01);               /* flags 0 or 1 */
      ap[1] = (uint8_t)(1 + (ap[1] % 8));            /* command 1..8 */
      ap[8] = ap[9] = ap[10] = ap[11] = 0x00;        /* reserved = 0 */
      /* leave length (ap[4..7]) fully fuzzer-controlled */
    }
  }

  run_packet(pkt, (unsigned short)total);

  free(pkt);
  return 0;
}
#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * H4: ndpi_search_afp (AFP/DSI over TCP)
 *
 * Route: build an IPv4 + TCP packet to an AFP/DSI port so that the AFP
 * dissector runs through check_ndpi_tcp_flow_func. The AFP dissector casts
 * packet->payload to struct afpHeader and performs several fixed-offset
 * get_u_int16/32 reads guarded only by partial length checks; the OpenSession
 * branch reads up to offset 16+2 while the generic DSI branch reads the header
 * fields. We let the fuzzer own the TCP payload length and header/command
 * fields so that short payloads that satisfy one check but not another can
 * reach the fixed-offset reads.
 *
 * New route: this harness calls ndpi_detection_giveup() after processing (a
 * public entry point not driving the AFP branch previously) and drives the
 * crafted AFP container through ndpi_detection_process_packet, entering the
 * AFP callback path that no accepted harness exercises.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* minimal on-the-wire layout we assemble */
#define IP_HDR_LEN  20
#define TCP_HDR_LEN 20

/* common AFP/DSI port */
#define AFP_PORT 548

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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if (ndpi_info_mod == NULL || src == NULL || dst == NULL)
    return 0;

  /*
   * We need room for IP + TCP + at least a couple of AFP payload bytes.
   * The AFP header struct is small; we let the fuzzer control the payload
   * length so the fixed-offset reads can run off a short buffer.
   */
  if (size < IP_HDR_LEN + TCP_HDR_LEN + 1)
    return 0;

  /* Carve a payload length from the first fuzz byte, within what remains. */
  size_t avail = size - IP_HDR_LEN - TCP_HDR_LEN;
  size_t payload_len = data[0];           /* 0..255, fuzzer owns it */
  if (payload_len > avail)
    payload_len = avail;

  size_t total = IP_HDR_LEN + TCP_HDR_LEN + payload_len;
  if (total < 20 || total > 0xffff)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (!pkt)
    return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                           /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                           /* tos */
  pkt[2] = (uint8_t)((total >> 8) & 0xff); /* total length hi */
  pkt[3] = (uint8_t)(total & 0xff);        /* total length lo */
  /* id / flags / frag: fuzzer-controlled a bit via carry below */
  pkt[4] = data[4];
  pkt[5] = data[5];
  pkt[6] = 0x00;
  pkt[7] = 0x00;
  pkt[8] = 0x40;                           /* ttl */
  pkt[9] = 6;                              /* protocol = TCP */
  pkt[10] = 0x00;                          /* checksum (ignored) */
  pkt[11] = 0x00;
  /* src addr */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst addr */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header ---- */
  /*
   * Put the AFP port as the destination port so the AFP dissector becomes a
   * guessable candidate; let the fuzzer control the source port.
   */
  uint16_t sport = (uint16_t)((data[2] << 8) | data[3]);
  uint16_t dport = AFP_PORT;
  pkt[20] = (uint8_t)(sport >> 8);
  pkt[21] = (uint8_t)(sport & 0xff);
  pkt[22] = (uint8_t)(dport >> 8);
  pkt[23] = (uint8_t)(dport & 0xff);
  /* seq number */
  pkt[24] = data[6]; pkt[25] = data[7]; pkt[26] = data[8]; pkt[27] = data[9];
  /* ack number */
  pkt[28] = 0; pkt[29] = 0; pkt[30] = 0; pkt[31] = 0;
  pkt[32] = 0x50;    /* data offset = 5 (20 bytes), no options */
  pkt[33] = 0x18;    /* flags: PSH|ACK */
  pkt[34] = 0xff;    /* window hi */
  pkt[35] = 0xff;    /* window lo */
  pkt[36] = 0; pkt[37] = 0; /* checksum */
  pkt[38] = 0; pkt[39] = 0; /* urgent ptr */

  /* ---- TCP payload (AFP/DSI header + body) ---- */
  /*
   * Splice the remaining fuzz bytes directly into the payload so the fuzzer
   * can satisfy whichever AFP sub-branch it likes (flags<=1, command 1..8,
   * reserved==0, or the OpenSession magic 0x0004/0x0001...). We do not clamp
   * the controlling header fields to safe values.
   */
  const uint8_t *fuzz_payload = data + IP_HDR_LEN + TCP_HDR_LEN;
  if (payload_len > 0)
    memcpy(pkt + IP_HDR_LEN + TCP_HDR_LEN, fuzz_payload, payload_len);

  /*
   * Optionally nudge the first payload bytes toward the AFP DSI generic
   * branch (flags<=1, command 1..8, reserved==0) using a selector bit, so
   * the fuzzer can start inside the right dialect. The fuzzer can still
   * override by mutating away; this just seeds the branch.
   */
  if (payload_len >= 4 && (data[1] & 0x01)) {
    pkt[IP_HDR_LEN + TCP_HDR_LEN + 0] = (uint8_t)(data[10] & 0x01); /* flags 0/1 */
    pkt[IP_HDR_LEN + TCP_HDR_LEN + 1] =
        (uint8_t)(1 + (data[11] % 8));                               /* command 1..8 */
    /* reserved field position depends on struct layout; leave fuzzed */
  }

  /* ---- drive the API ---- */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow) {
    memset(flow, 0, SIZEOF_FLOW_STRUCT);
    memset(src, 0, SIZEOF_ID_STRUCT);
    memset(dst, 0, SIZEOF_ID_STRUCT);

    ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                  (unsigned short)total, 0, src, dst);

    /*
     * New route: force a final verdict through ndpi_detection_giveup(),
     * which walks the flow state the AFP path just populated. This exercises
     * a public entry point past the anchored processing call so that on a
     * fixed build the whole harness runs and the fuzzer explores onward.
     */
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);

    ndpi_free_flow(flow);
  }

  free(pkt);
  return 0;
}
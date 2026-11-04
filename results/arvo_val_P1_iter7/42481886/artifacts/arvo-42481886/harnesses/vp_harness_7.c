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

/* Minimal IPv4 + TCP header layout we build by hand. */
#define IP_HLEN   20
#define TCP_HLEN  20
#define L4_OFF    (IP_HLEN)
#define PAY_OFF   (IP_HLEN + TCP_HLEN)

/* AFP/DSI header is 16 bytes:
 *   flags(1) command(1) requestID(2) writeOffset/errorCode(4) length(4) reserved(4)
 * We emit exactly that many payload bytes to hit the fixed-offset reads. */
#define AFP_HDR_LEN 16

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

  /* We need some bytes to carve controlling AFP fields from. */
  if (size < 8) return 0;

  /*
   * Build a correctly-sized packet so that the ONLY over-read opportunity
   * is AFP's own fixed-offset parsing on a short payload. We deliberately
   * keep the TCP payload exactly AFP_HDR_LEN bytes so:
   *   - it is well under 128 (avoids AFP's large-chunk early return),
   *   - it is < 22 (so the OpenSession branch's >=22 fixed reads at offset
   *     16 would over-read IF that branch were taken with a short buffer),
   *   - but still >= sizeof(afpHeader) so ndpi_search_afp enters.
   *
   * The AFP DSI header fields (flags, command, reserved, length) come
   * straight from the fuzz input so libFuzzer owns the branch decisions
   * (h->flags<=1, command 1..8, reserved==0, length check).
   */
  const unsigned total_len = PAY_OFF + AFP_HDR_LEN;
  unsigned char *pkt = (unsigned char *)malloc(total_len);
  if (pkt == NULL) return 0;
  memset(pkt, 0, total_len);

  /* ---- IPv4 header ---- */
  pkt[0]  = 0x45;                  /* version 4, IHL 5 */
  pkt[1]  = 0x00;                  /* DSCP/ECN */
  pkt[2]  = (total_len >> 8) & 0xff;   /* total length high */
  pkt[3]  = total_len & 0xff;          /* total length low (matches buffer) */
  pkt[4]  = 0x00; pkt[5] = 0x00;   /* id */
  pkt[6]  = 0x40; pkt[7] = 0x00;   /* flags/frag (DF) */
  pkt[8]  = 0x40;                  /* ttl */
  pkt[9]  = 6;                     /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;  /* checksum (ignored) */
  /* src ip */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst ip */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header ---- */
  /* Source port: let the fuzzer drive it so various dispatch orderings
   * are reachable, but keep the AFP-registered port on the dest side so
   * the AFP dissector is the guessed/targeted protocol. */
  uint16_t sport = (uint16_t)((data[0] << 8) | data[1]);
  uint16_t dport = 548; /* AFP over TCP/IP */
  pkt[L4_OFF + 0] = (sport >> 8) & 0xff;
  pkt[L4_OFF + 1] = sport & 0xff;
  pkt[L4_OFF + 2] = (dport >> 8) & 0xff;
  pkt[L4_OFF + 3] = dport & 0xff;
  /* seq */
  pkt[L4_OFF + 4] = 0; pkt[L4_OFF + 5] = 0; pkt[L4_OFF + 6] = 0; pkt[L4_OFF + 7] = 1;
  /* ack */
  pkt[L4_OFF + 8] = 0; pkt[L4_OFF + 9] = 0; pkt[L4_OFF + 10] = 0; pkt[L4_OFF + 11] = 0;
  /* data offset = 5 (20 bytes), reserved 0 */
  pkt[L4_OFF + 12] = 0x50;
  /* flags: PSH|ACK so it's treated as a data-carrying segment */
  pkt[L4_OFF + 13] = 0x18;
  /* window */
  pkt[L4_OFF + 14] = 0xff; pkt[L4_OFF + 15] = 0xff;
  /* checksum / urgent */
  pkt[L4_OFF + 16] = 0; pkt[L4_OFF + 17] = 0;
  pkt[L4_OFF + 18] = 0; pkt[L4_OFF + 19] = 0;

  /* ---- AFP / DSI payload (fixed-offset read target) ----
   * Fill all 16 header bytes from the fuzz input so flags/command/reserved/
   * length are attacker-controlled. The library reads:
   *   offset 0  : flags
   *   offset 1  : command
   *   offset 2-3: requestID (get16)
   *   offset 4-7: writeOffset/errorCode (get32)
   *   offset 8-11: length (get32)
   *   offset 12-15: reserved (get32)
   * On a short/odd payload the DSI branch's length arithmetic and the
   * OpenSession branch's offset-16 reads are the unchecked assumptions
   * mirroring the DNS get16 over-read root cause.
   */
  {
    size_t avail = size - 2;              /* bytes after sport */
    size_t copy = avail < AFP_HDR_LEN ? avail : AFP_HDR_LEN;
    memcpy(pkt + PAY_OFF, data + 2, copy);
    /* remaining header bytes stay zero (reserved==0 is plausible) */
  }

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) { free(pkt); return 0; }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* Drive the real public API: this dispatches through
   * ndpi_detection_process_packet -> check_ndpi_tcp_flow_func -> AFP dissector,
   * exercising ndpi_search_afp's fixed-offset reads on a short payload. */
  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                (unsigned short)total_len, 0, src, dst);

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
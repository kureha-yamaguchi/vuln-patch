#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

/*
 * Harness H4: ndpi_search_afp (AFP/DSI over TCP)
 *
 * Route: build an IPv4+TCP packet whose TCP payload is a crafted AFP/DSI
 * header. We drive the AFP dissector through the shared
 * check_ndpi_tcp_flow_func dispatcher reached by
 * ndpi_detection_process_packet. The AFP parser reads several fixed-offset
 * get_u_int16/32 values guarded only by partial length checks; a payload
 * exactly sizeof(struct afpHeader) long (or just under one of the gated
 * branches) exercises those trusted-offset reads.
 *
 * To avoid the unrelated soulseek over-read noise, we fix the TCP ports to
 * the AFP port (548) so the guessed protocol / port-based dispatch steers
 * toward AFP, and we keep the payload small (<=128) so AFP does not bail out
 * on the >128 length branch.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src = NULL;
static struct ndpi_id_struct *g_dst = NULL;

/* minimal IPv4 + TCP header sizes */
#define IP_HLEN   20
#define TCP_HLEN  20
#define AFP_PORT  548

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL)
      return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    g_src = ndpi_malloc(SIZEOF_ID_STRUCT);
    g_dst = ndpi_malloc(SIZEOF_ID_STRUCT);
    if (g_src == NULL || g_dst == NULL)
      return 0;
  }

  /*
   * We need some bytes to carve a payload. The AFP header is small; cap the
   * payload length to keep AFP from taking the >128 early-return branch and
   * to keep per-input work tiny.
   */
  if (size < 1)
    return 0;

  /* first byte selects how long the AFP payload is (bounded) */
  size_t payload_len = data[0];
  data++;
  size -= 1;

  /* AFP must be <= 128 to pass the "large chunk" early return, and we want to
   * probe around sizeof(afpHeader) (16) and the >=22 OpenSession gate. */
  if (payload_len > 128) payload_len = 128;
  if (payload_len > size) payload_len = size;

  /* require at least a minimal AFP-ish payload so we actually reach the
   * fixed-offset reads; but still allow short ones to probe the gates. */
  if (payload_len < 1)
    return 0;

  const size_t total = IP_HLEN + TCP_HLEN + payload_len;
  if (total > 0xFFFF)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                      /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                      /* DSCP/ECN */
  pkt[2] = (uint8_t)((total >> 8) & 0xFF);  /* total length high */
  pkt[3] = (uint8_t)(total & 0xFF);         /* total length low  */
  pkt[4] = 0x00; pkt[5] = 0x00;      /* identification */
  pkt[6] = 0x00; pkt[7] = 0x00;      /* flags/frag */
  pkt[8] = 0x40;                      /* TTL */
  pkt[9] = 6;                         /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;    /* checksum (ignored) */
  /* src/dst addresses */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header ---- */
  /* source port = AFP_PORT so port-based dispatch/guessing favours AFP */
  pkt[20] = (uint8_t)((AFP_PORT >> 8) & 0xFF);
  pkt[21] = (uint8_t)(AFP_PORT & 0xFF);
  /* dest port = AFP_PORT as well */
  pkt[22] = (uint8_t)((AFP_PORT >> 8) & 0xFF);
  pkt[23] = (uint8_t)(AFP_PORT & 0xFF);
  /* seq number */
  pkt[24] = 0; pkt[25] = 0; pkt[26] = 0; pkt[27] = 1;
  /* ack number */
  pkt[28] = 0; pkt[29] = 0; pkt[30] = 0; pkt[31] = 0;
  /* data offset (5 << 4) = 20 bytes, no options */
  pkt[32] = (5 << 4);
  pkt[33] = 0x18;  /* flags: PSH|ACK */
  pkt[34] = 0xFF; pkt[35] = 0xFF;  /* window */
  pkt[36] = 0x00; pkt[37] = 0x00;  /* checksum */
  pkt[38] = 0x00; pkt[39] = 0x00;  /* urgent ptr */

  /* ---- TCP payload: AFP/DSI header, fuzzer-owned ---- */
  uint8_t *payload = pkt + IP_HLEN + TCP_HLEN;

  /*
   * struct afpHeader layout (DSI) is:
   *   u_int8_t  flags;    offset 0
   *   u_int8_t  command;  offset 1
   *   u_int16_t requestId;offset 2
   *   u_int32_t length;   offset 4..7 (or errorCode union)
   *   ...reserved...
   *
   * We let the fuzzer drive the whole payload directly so it can satisfy the
   * h->flags<=1 / command 1..8 / reserved==0 gate OR the OpenSession
   * magic-value gate on its own. We do NOT clamp these controlling fields.
   */
  memcpy(payload, data, payload_len);

  /*
   * Bias the first two bytes toward the DSI header validity gate when the
   * fuzzer hasn't found it yet, but only lightly: keep the fuzzer's bytes for
   * most of the header so mutation can explore both the OpenSession and the
   * generic-DSI branches and the fixed-offset reads past the end.
   *
   * We intentionally leave flags/command/length under fuzzer control; no
   * clamping of the length field so the
   * payload_packet_len >= sizeof(afpHeader)+ntohl(length) check can be
   * probed with attacker-controlled length.
   */

  /* ---- drive the real API ---- */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                (unsigned short)total, 0, g_src, g_dst);

  /*
   * NEW ROUTE: after the primary dissection, exercise ndpi_detection_giveup,
   * which is in the region's call graph but not driven on this AFP path by
   * other harnesses in the same shape. This also pushes the flow through
   * ndpi_guess_* / category-fill logic rather than the soulseek path.
   */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
  }

  ndpi_free_flow(flow);
  free(pkt);

  return 0;
}
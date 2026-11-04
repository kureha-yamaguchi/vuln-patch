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

/* AFP/DSI default TCP port */
#define AFP_PORT 548

/* Minimal IPv4 + TCP header sizes */
#define IP_HLEN  20
#define TCP_HLEN 20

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
   * We carve an AFP/DSI payload from the fuzz bytes and splice it into a
   * well-formed IPv4+TCP container directed at the AFP port.  The AFP
   * dissector (ndpi_search_afp) performs fixed-offset get_u_int16/32 reads
   * guarded only partially by payload_packet_len checks: that is the
   * sibling of the DNS get16 "assume N more bytes remain" root cause.
   *
   * To keep the dissector running on the guessed-protocol path (AFP), and
   * to avoid other large-payload dissectors (e.g. soulseek) which require
   * bigger payloads, we constrain the AFP payload to a small size
   * (<= 128, as AFP bails out above that) and start right at the AFP
   * header boundary so the fuzzer explores inside the AFP dialect.
   */

  /* We need at least a few bytes of control + some payload. */
  if (size < 4)
    return 0;

  /* First byte selects the AFP payload length in a range that exercises
   * the fixed-offset reads: [1 .. 128].  We deliberately allow short
   * payloads (below the 22-byte OpenSession guard, below sizeof(afpHeader))
   * so the violated assumption can fire. */
  size_t afp_len = (size_t)(data[0] % 129);   /* 0..128 */
  if (afp_len == 0)
    afp_len = 1;

  const uint8_t *afp_src = data + 1;
  size_t afp_avail = size - 1;
  if (afp_len > afp_avail)
    afp_len = afp_avail;
  if (afp_len == 0)
    return 0;

  /* Cap total so we never cross into the "large payload" dissectors. */
  if (afp_len > 128)
    afp_len = 128;

  size_t total_len = IP_HLEN + TCP_HLEN + afp_len;
  if (total_len > 0xFFFF)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(total_len);
  if (!pkt)
    return 0;
  memset(pkt, 0, total_len);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                               /* version 4, IHL 5 */
  pkt[1] = 0x00;                               /* TOS */
  pkt[2] = (uint8_t)((total_len >> 8) & 0xFF); /* total length hi */
  pkt[3] = (uint8_t)(total_len & 0xFF);        /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x01;                /* id */
  pkt[6] = 0x40; pkt[7] = 0x00;                /* flags/frag (DF) */
  pkt[8] = 0x40;                               /* TTL */
  pkt[9] = 0x06;                               /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;              /* checksum (ignored) */
  /* src ip 10.0.0.1 */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst ip 10.0.0.2 */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header ---- */
  uint8_t *tcp = pkt + IP_HLEN;
  /* source port: let the fuzzer pick some of it, but keep a plausible
   * ephemeral value; destination port is AFP so AFP is the guessed proto. */
  uint16_t sport = 40000 + (data[1] & 0x7F);
  tcp[0] = (uint8_t)((sport >> 8) & 0xFF);
  tcp[1] = (uint8_t)(sport & 0xFF);
  tcp[2] = (uint8_t)((AFP_PORT >> 8) & 0xFF); /* dest port = AFP */
  tcp[3] = (uint8_t)(AFP_PORT & 0xFF);
  /* sequence / ack */
  tcp[4] = 0x00; tcp[5] = 0x00; tcp[6] = 0x00; tcp[7] = 0x01;
  tcp[8] = 0x00; tcp[9] = 0x00; tcp[10] = 0x00; tcp[11] = 0x00;
  tcp[12] = (uint8_t)((TCP_HLEN / 4) << 4);   /* data offset = 5 words */
  tcp[13] = 0x18;                             /* flags: PSH|ACK */
  tcp[14] = 0xFF; tcp[15] = 0xFF;             /* window */
  tcp[16] = 0x00; tcp[17] = 0x00;             /* checksum */
  tcp[18] = 0x00; tcp[19] = 0x00;             /* urg ptr */

  /* ---- AFP/DSI payload ---- */
  uint8_t *pl = pkt + IP_HLEN + TCP_HLEN;
  memcpy(pl, afp_src, afp_len);

  /*
   * Optionally steer some bytes toward the AFP "DSI generic" branch so the
   * fixed-offset reads are more likely exercised, while still letting the
   * fuzzer explore freely.  We only touch the first header-ish bytes and
   * only when the payload is at least as long as a minimal AFP header.
   *
   * Byte layout of struct afpHeader (conceptual): flags, command, request_id,
   * length, reserved.  The dissector checks:
   *   h->flags <= 1
   *   h->command in 1..8
   *   h->reserved == 0
   *   payload_packet_len >= sizeof(afpHeader) + ntohl(h->length)
   * We let the fuzzer control these by not forcing them, except giving a
   * gentle nudge when the control byte asks for it.
   */
  if ((data[0] & 0x80) && afp_len >= 2) {
    pl[0] = data[0] & 0x01;                 /* flags: 0 or 1 */
    pl[1] = 1 + (data[1] % 8);              /* command: 1..8 */
  }

  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!ndpi_flow) {
    free(pkt);
    return 0;
  }
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt,
                                (unsigned short)total_len, 0, src, dst);

  ndpi_free_flow(ndpi_flow);
  free(pkt);

  return 0;
}
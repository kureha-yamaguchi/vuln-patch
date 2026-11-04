#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

/* AFP/DSI header as the dissector casts it (struct afpHeader):
   byte0 flags, byte1 command, bytes2-3 requestId, bytes4-7 length (dataOffset/errorCode),
   bytes8-11 length, bytes12-15 reserved -> at least 16 bytes.
   The dissector's second branch tests:
     h->flags <= 1
     1 <= h->command <= 8
     h->reserved == 0
     payload_packet_len >= sizeof(afpHeader) + ntohl(h->length)
   Several get_u_int16/32 reads at fixed offsets are guarded only by
   payload_packet_len >= sizeof(afpHeader); the OpenSession branch reads up
   to offset 16+2 under a separate >=22 gate. We size the payload to exactly
   sizeof(afpHeader) and let the fuzzer own the header fields so a value that
   violates the fixed-offset-read assumption can over-read. */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* We don't know sizeof(struct afpHeader) at compile time here (type is in
   afp.c, not a public header), but the dissector only requires the payload
   to be >= that size and, crucially, <= 128. The documented header is 16
   bytes. Use a payload length the fuzzer controls within [16, 64] so we are
   above any plausible afpHeader size and far below the 128/soulseek regime. */

#define AFP_PORT 548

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

  /* Need a few bytes to carve header fields from. */
  if (size < 8)
    return 0;

  /* Carve the AFP/DSI header fields directly from the fuzz input so the
     fuzzer owns flags/command/reserved/length and can drive a value that
     violates the dissector's fixed-offset-read assumption. */
  uint8_t afp_flags   = data[0];
  uint8_t afp_command = data[1];
  uint8_t afp_req0    = data[2];
  uint8_t afp_req1    = data[3];
  /* 32-bit "length" at offset 8..11; carve the low bytes so (len+hdr) math
     is attacker-influenced. */
  uint32_t afp_length = ((uint32_t)data[4] << 24) | ((uint32_t)data[5] << 16) |
                        ((uint32_t)data[6] << 8)  | ((uint32_t)data[7]);

  /* Choose a small AFP payload length in [16, 40]: above the documented
     16-byte afpHeader so fixed-offset reads happen, well under 128 so we
     never enter soulseek's large-payload regime or AFP's >128 early return. */
  size_t afp_payload_len = 16 + (data[0] & 0x1F); /* 16..47 */

  /* Build the packet: IPv4 (20) + TCP (20) + AFP payload. */
  const size_t ip_hdr_len  = 20;
  const size_t tcp_hdr_len = 20;
  size_t total = ip_hdr_len + tcp_hdr_len + afp_payload_len;
  if (total > 0xFFFF)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0]  = 0x45;                         /* version 4, IHL 5 */
  pkt[1]  = 0x00;                         /* DSCP/ECN */
  pkt[2]  = (uint8_t)((total >> 8) & 0xFF); /* total length hi (matches alloc) */
  pkt[3]  = (uint8_t)(total & 0xFF);        /* total length lo */
  pkt[4]  = 0x00; pkt[5] = 0x00;          /* id */
  pkt[6]  = 0x40; pkt[7] = 0x00;          /* flags/frag (DF) */
  pkt[8]  = 0x40;                         /* TTL */
  pkt[9]  = 0x06;                         /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;         /* checksum (unchecked) */
  /* src ip */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst ip */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header ---- */
  /* Pin both ports to AFP/DSI (548) so the guessed protocol is AFP and the
     AFP dissector runs first; this keeps us off the unrelated soulseek path
     that a free destination port would otherwise reach. */
  pkt[20] = (uint8_t)((AFP_PORT >> 8) & 0xFF); /* src port hi */
  pkt[21] = (uint8_t)(AFP_PORT & 0xFF);        /* src port lo */
  pkt[22] = (uint8_t)((AFP_PORT >> 8) & 0xFF); /* dst port hi */
  pkt[23] = (uint8_t)(AFP_PORT & 0xFF);        /* dst port lo */
  pkt[24] = 0x00; pkt[25] = 0x00; pkt[26] = 0x00; pkt[27] = 0x00; /* seq */
  pkt[28] = 0x00; pkt[29] = 0x00; pkt[30] = 0x00; pkt[31] = 0x00; /* ack */
  pkt[32] = 0x50;                         /* data offset = 5 (20 bytes), no opts */
  pkt[33] = 0x18;                         /* flags PSH+ACK */
  pkt[34] = 0xFF; pkt[35] = 0xFF;         /* window */
  pkt[36] = 0x00; pkt[37] = 0x00;         /* checksum */
  pkt[38] = 0x00; pkt[39] = 0x00;         /* urgent ptr */

  /* ---- AFP/DSI payload (the afpHeader fields the dissector reads) ---- */
  uint8_t *p = pkt + ip_hdr_len + tcp_hdr_len;
  p[0] = afp_flags;    /* h->flags    */
  p[1] = afp_command;  /* h->command  */
  p[2] = afp_req0;     /* requestId   */
  p[3] = afp_req1;
  /* offset 4..7 : dataOffset/errorCode union (OpenSession needs 0) */
  p[4] = 0; p[5] = 0; p[6] = 0; p[7] = 0;
  /* offset 8..11 : h->length (big-endian), fuzzer-controlled */
  p[8]  = (uint8_t)((afp_length >> 24) & 0xFF);
  p[9]  = (uint8_t)((afp_length >> 16) & 0xFF);
  p[10] = (uint8_t)((afp_length >> 8) & 0xFF);
  p[11] = (uint8_t)(afp_length & 0xFF);
  /* offset 12..15 : reserved (dissector wants h->reserved == 0 for DSI branch,
     but we let the fuzzer flip it occasionally via the remaining input) */
  if (size > 8) {
    size_t extra = afp_payload_len - 12;
    size_t avail = size - 8;
    size_t copy = extra < avail ? extra : avail;
    if (copy > 0)
      memcpy(p + 12, data + 8, copy);
  }

  /* Drive the packet through the real public API; this dispatches via
     check_ndpi_tcp_flow_func into ndpi_search_afp for the AFP port. */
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

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
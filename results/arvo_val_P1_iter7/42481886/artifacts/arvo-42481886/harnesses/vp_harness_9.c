#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

/*
 * H4: ndpi_search_afp (AFP/DSI over TCP).
 *
 * Root cause under study: a dissector reached through check_ndpi_tcp_flow_func's
 * callback table reads fixed offsets into packet->payload guarded only by a single
 * length check, so a payload one or two bytes shorter than the largest fixed read
 * over-reads the heap-allocated packet copy. ndpi_search_afp makes exactly this
 * assumption: it gates the DSI OpenSession branch on payload_packet_len >= 22 but
 * the sizeof(afpHeader)==16 gate lets the h->flags/command/reserved/length reads
 * (and the ntohl(h->length) arithmetic) run for payloads as short as 16 bytes.
 *
 * Route taken here is DIFFERENT from the DNS/get16 anchor and from the previously
 * rejected soulseek/yahoo paths: we force the flow's guessed protocol to AFP by
 * picking an AFP-registered TCP port and we keep the packet SMALL (<= ~24 bytes)
 * so that the large-payload dissectors (soulseek >= 50ish, yahoo) are NOT driven.
 * check_ndpi_tcp_flow_func will still walk the callback table, but with a payload
 * this short only the short-payload fixed-offset dissectors (AFP among them) do
 * real work; the previously-flagged over-readers need more bytes than we emit.
 *
 * We build an IPv4 + TCP container in the harness and splice fuzzer bytes into the
 * AFP/DSI header fields (flags, command, reserved, length) so the fuzzer starts
 * inside the AFP dialect. The controlling fields (payload length, the DSI length
 * word) are taken straight from the input with no clamping.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* AFP/DSI default port. */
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

  /*
   * We need at least a few control bytes. The AFP DSI header is 16 bytes:
   *   byte 0 : flags     (must be <= 1 for the DSI branch)
   *   byte 1 : command   (must be 1..8)
   *   byte 2-3: requestID
   *   byte 4-7: errorCode/dataOffset
   *   byte 8-11: length (big-endian)
   *   byte 12-15: reserved (must be 0)
   * To hit the fixed-offset reads with the tightest bounds, emit a payload of
   * length between 16 and 24 bytes -- enough for the header, short enough to
   * keep large-payload dissectors idle.
   */
  if (size < 6)
    return 0;

  /* Carve AFP control fields from the fuzz input (no clamping of the length word). */
  uint8_t  afp_flags    = data[0];          /* fuzzer owns; DSI branch wants <=1 */
  uint8_t  afp_command  = data[1];          /* fuzzer owns; DSI branch wants 1..8 */
  uint8_t  afp_reserved = data[2];          /* fuzzer owns; DSI branch wants 0 */
  uint32_t afp_length   = ((uint32_t)data[3] << 8) | (uint32_t)data[4]; /* DSI length */

  /* Choose AFP payload length in [16 .. 24], driven by a fuzz byte. */
  unsigned afp_payload_len = 16u + (unsigned)(data[5] % 9u); /* 16..24 */

  /* Build a small AFP/DSI payload, header from control fields, rest from input. */
  uint8_t afp_payload[24];
  memset(afp_payload, 0, sizeof(afp_payload));
  afp_payload[0] = afp_flags;
  afp_payload[1] = afp_command;
  /* bytes 2..3 requestID: from input if available */
  if (size > 6) afp_payload[2] = data[6];
  if (size > 7) afp_payload[3] = data[7];
  /* bytes 4..7 */
  for (unsigned k = 4; k < 8; k++) {
    size_t idx = 8 + (k - 4);
    if (size > idx) afp_payload[k] = data[idx];
  }
  /* bytes 8..11 length (big-endian) -- splice the fuzzer-chosen length */
  afp_payload[8]  = 0;
  afp_payload[9]  = 0;
  afp_payload[10] = (uint8_t)((afp_length >> 8) & 0xff);
  afp_payload[11] = (uint8_t)(afp_length & 0xff);
  /* bytes 12..15 reserved */
  afp_payload[12] = afp_reserved;
  /* trailing bytes 16..afp_payload_len-1 from input remainder */
  for (unsigned k = 16; k < afp_payload_len; k++) {
    size_t idx = 12 + (k - 16);
    if (size > idx) afp_payload[k] = data[idx];
  }

  /* Assemble IPv4 (20) + TCP (20) + AFP payload. */
  const unsigned ip_hdr_len  = 20;
  const unsigned tcp_hdr_len = 20;
  const unsigned total_len   = ip_hdr_len + tcp_hdr_len + afp_payload_len;

  if (total_len > 1500)
    return 0;

  uint8_t pkt[1500];
  memset(pkt, 0, sizeof(pkt));

  /* --- IPv4 header --- */
  pkt[0] = 0x45;                      /* version 4, IHL 5 */
  pkt[1] = 0x00;                      /* TOS */
  pkt[2] = (uint8_t)((total_len >> 8) & 0xff);  /* total length (matches alloc) */
  pkt[3] = (uint8_t)(total_len & 0xff);
  pkt[4] = 0x00; pkt[5] = 0x01;       /* id */
  pkt[6] = 0x40; pkt[7] = 0x00;       /* flags/frag (DF) */
  pkt[8] = 0x40;                      /* TTL */
  pkt[9] = 0x06;                      /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;     /* checksum (ignored) */
  /* src ip 10.0.0.1 */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst ip 10.0.0.2 */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* --- TCP header --- */
  /* Put AFP port as destination so the guesser maps the flow to AFP. */
  uint16_t sport = AFP_PORT;
  uint16_t dport = AFP_PORT;
  pkt[20] = (uint8_t)((sport >> 8) & 0xff);
  pkt[21] = (uint8_t)(sport & 0xff);
  pkt[22] = (uint8_t)((dport >> 8) & 0xff);
  pkt[23] = (uint8_t)(dport & 0xff);
  pkt[24] = 0x00; pkt[25] = 0x00; pkt[26] = 0x00; pkt[27] = 0x01; /* seq */
  pkt[28] = 0x00; pkt[29] = 0x00; pkt[30] = 0x00; pkt[31] = 0x00; /* ack */
  pkt[32] = (uint8_t)((tcp_hdr_len / 4) << 4);  /* data offset = 5 (20 bytes) */
  pkt[33] = 0x18;                               /* flags: PSH+ACK */
  pkt[34] = 0xff; pkt[35] = 0xff;               /* window */
  pkt[36] = 0x00; pkt[37] = 0x00;               /* checksum */
  pkt[38] = 0x00; pkt[39] = 0x00;               /* urg ptr */

  /* --- AFP payload --- */
  memcpy(pkt + ip_hdr_len + tcp_hdr_len, afp_payload, afp_payload_len);

  /* Run one fresh flow through the real detection entry point. */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt, (unsigned short)total_len,
                                0, src, dst);

  ndpi_free_flow(flow);
  return 0;
}
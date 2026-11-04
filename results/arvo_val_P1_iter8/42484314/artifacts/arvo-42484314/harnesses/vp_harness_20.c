#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

/* Globals the reader_util expects, same as the reference harness */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/*
 * H2: check_content_type_and_change_protocol
 *
 * Route: build an in-memory flow and drive ndpi_detection_process_packet
 * directly (NOT through the pcap workflow path the reference harness uses).
 * The first synthetic packet starts with "HTTP/1." so ndpi_check_http_tcp
 * takes the HTTP-response branch -> ndpi_parse_packet_line_info ->
 * check_content_type_and_change_protocol -> ndpi_int_http_add_connection ->
 * ndpi_http_check_content. We then replay further small segments as EXTRA
 * packets to re-enter ndpi_search_http_tcp_again over a freed prior buffer.
 *
 * We use the real public API: ndpi_init_detection_module,
 * ndpi_set_protocol_detection_bitmask2, ndpi_finalize_initalization,
 * ndpi_flow_malloc, ndpi_detection_process_packet, ndpi_detection_giveup,
 * ndpi_flow_free, plus ndpi_calloc / ndpi_free for the id structs.
 *
 * This differs from the accepted set: it opens the response-first branch
 * (check_content_type_and_change_protocol) by hand-building raw IPv4/TCP
 * frames instead of relying on PCAP file parsing, and it reaches the region
 * via a distinct frame-construction / extra-packet replay sequence.
 */

static struct ndpi_detection_module_struct *module = NULL;

/* Build a minimal IPv4 + TCP packet with a given payload into out[].
 * Returns total length. buf must have room for 20 + 20 + payload_len. */
static unsigned short build_ip_tcp(uint8_t *out, unsigned short cap,
                                   const uint8_t *payload, unsigned short payload_len,
                                   uint16_t sport, uint16_t dport,
                                   uint32_t seq) {
  unsigned short total = 20 + 20 + payload_len;
  if (total > cap) {
    payload_len = cap - 40;
    total = 40 + payload_len;
  }
  memset(out, 0, 40);

  /* IPv4 header */
  out[0] = 0x45;                 /* version 4, ihl 5 */
  out[1] = 0x00;                 /* tos */
  out[2] = (total >> 8) & 0xff;  /* total length */
  out[3] = total & 0xff;
  out[4] = 0x00; out[5] = 0x01;  /* id */
  out[6] = 0x40; out[7] = 0x00;  /* flags/frag (DF) */
  out[8] = 0x40;                 /* ttl */
  out[9] = 0x06;                 /* protocol = TCP */
  out[10] = 0x00; out[11] = 0x00;/* checksum (unchecked) */
  /* src ip 10.0.0.1 */
  out[12] = 10; out[13] = 0; out[14] = 0; out[15] = 1;
  /* dst ip 10.0.0.2 */
  out[16] = 10; out[17] = 0; out[18] = 0; out[19] = 2;

  /* TCP header at offset 20 */
  out[20] = (sport >> 8) & 0xff; out[21] = sport & 0xff;
  out[22] = (dport >> 8) & 0xff; out[23] = dport & 0xff;
  out[24] = (seq >> 24) & 0xff; out[25] = (seq >> 16) & 0xff;
  out[26] = (seq >> 8) & 0xff;  out[27] = seq & 0xff;
  out[28] = 0; out[29] = 0; out[30] = 0; out[31] = 0; /* ack */
  out[32] = 0x50;                /* data offset 5 (20 bytes), no options */
  out[33] = 0x18;                /* flags: PSH+ACK */
  out[34] = 0xff; out[35] = 0xff;/* window */
  out[36] = 0x00; out[37] = 0x00;/* checksum (unchecked) */
  out[38] = 0x00; out[39] = 0x00;/* urgent */

  if (payload_len > 0 && payload != NULL)
    memcpy(out + 40, payload, payload_len);

  return total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* One-time library init */
  if (module == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    module = ndpi_init_detection_module(ndpi_no_prefs);
    if (module == NULL)
      return 0;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }

  if (size < 1)
    return 0;

  /* Per-input flow and id structs allocated through the real API */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src = ndpi_calloc(1, SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst = ndpi_calloc(1, SIZEOF_ID_STRUCT);
  if (src == NULL || dst == NULL) {
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    ndpi_flow_free(flow);
    return 0;
  }

  /*
   * First packet payload: force the HTTP response branch.
   * Scaffold the status line + a Content-Type header, then let the fuzzer
   * own the remaining header value bytes. We carve the status code and the
   * content-type tail from the fuzz input and give libFuzzer the whole range.
   */
  static const char resp_head[] =
      "HTTP/1.1 200 OK\r\nContent-Type: application/";

  /* Build first-packet payload buffer. */
  size_t head_len = sizeof(resp_head) - 1;
  size_t tail_len = size;                 /* fuzzer-controlled tail */
  size_t p1_len = head_len + tail_len + 4; /* + CRLFCRLF */
  if (p1_len > 1400) {
    p1_len = 1400;
    if (head_len + 4 >= p1_len) tail_len = 0;
    else tail_len = p1_len - head_len - 4;
  }
  uint8_t *p1 = (uint8_t *)malloc(p1_len);
  if (p1 == NULL) {
    ndpi_free(src); ndpi_free(dst); ndpi_flow_free(flow);
    return 0;
  }
  size_t off = 0;
  memcpy(p1, resp_head, head_len);
  off = head_len;
  if (tail_len > 0) {
    memcpy(p1 + off, data, tail_len);
    off += tail_len;
  }
  p1[off++] = '\r'; p1[off++] = '\n';
  p1[off++] = '\r'; p1[off++] = '\n';
  size_t p1_payload = off;

  /* Wrap into an IPv4/TCP frame in an EXACT-SIZE buffer to catch overflows. */
  unsigned short frame_cap = (unsigned short)(40 + p1_payload);
  uint8_t *frame = (uint8_t *)malloc(frame_cap);
  if (frame == NULL) {
    free(p1);
    ndpi_free(src); ndpi_free(dst); ndpi_flow_free(flow);
    return 0;
  }
  unsigned short frame_len = build_ip_tcp(frame, frame_cap, p1,
                                          (unsigned short)p1_payload,
                                          80, 49152, 1000);

  /* First packet: establish HTTP response state (seeds content lines). */
  ndpi_detection_process_packet(module, flow, frame, frame_len,
                                1ULL, src, dst);

  free(frame);
  free(p1);

  /*
   * Now replay EXTRA packets over FRESH, independently allocated buffers.
   * Each extra packet's payload is derived from the fuzz input; the key is
   * that the previous buffer (p1/frame above) is already freed, so if the
   * flow retained content_line/content_disposition_line pointers into it,
   * the extra-packet re-entry (ndpi_search_http_tcp_again ->
   * ndpi_check_http_tcp -> check_content_type_and_change_protocol ->
   * ndpi_http_check_content) dereferences dangling memory.
   */
  for (int k = 0; k < 6; k++) {
    /* small, fuzz-derived extra payload */
    size_t ep_len = 32;
    uint8_t ep[64];
    memset(ep, 0, sizeof(ep));
    for (size_t i = 0; i < ep_len && i < size; i++)
      ep[i] = data[(i + (size_t)k * 7) % size];
    /* keep it HTTP-ish so dissector keeps processing */
    if (ep_len >= 16) {
      memcpy(ep, "Server: x\r\n", 11);
    }

    unsigned short ecap = (unsigned short)(40 + ep_len);
    uint8_t *ef = (uint8_t *)malloc(ecap);
    if (ef == NULL)
      break;
    unsigned short elen = build_ip_tcp(ef, ecap, ep,
                                       (unsigned short)ep_len,
                                       80, 49152, 2000 + (uint32_t)k * 100);

    ndpi_detection_process_packet(module, flow, ef, elen,
                                  (u_int64_t)(2 + k), src, dst);
    free(ef);

    if (!flow->check_extra_packets)
      break;
  }

  /* Finalise detection; exercises giveup path too. */
  {
    u_int8_t guessed = 0;
    (void) ndpi_detection_giveup(module, flow, 1, &guessed);
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_flow_free(flow);

  return 0;
}
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>
#include <errno.h>

/* Globals the reader_util expects to be defined (mirrors the reference harness). */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

static struct ndpi_detection_module_struct *g_ndpi = NULL;

/* ---- helpers to build a minimal libpcap-style raw IPv4/TCP packet ---- */

static void put16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
static void put32(uint8_t *p, uint32_t v) {
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff;
  p[2] = (v >> 8) & 0xff;  p[3] = v & 0xff;
}

/*
 * Build a raw IPv4 + TCP packet carrying `payload`. The buffer is written into
 * out (must be large enough). Returns total length.
 * src_port/dst_port in host byte order; set dst_port=554 for RTSP.
 */
static int build_tcp_packet(uint8_t *out, int out_cap,
                            uint16_t src_port, uint16_t dst_port,
                            uint32_t seq,
                            const uint8_t *payload, int payload_len) {
  int ip_hdr_len = 20;
  int tcp_hdr_len = 20;
  int total = ip_hdr_len + tcp_hdr_len + payload_len;
  if (total > out_cap) return -1;
  if (total > 0xffff) return -1;

  memset(out, 0, ip_hdr_len + tcp_hdr_len);

  /* IPv4 header */
  out[0] = 0x45;                 /* version 4, IHL 5 */
  out[1] = 0x00;                 /* TOS */
  put16(&out[2], (uint16_t)total);
  put16(&out[4], 0x0001);        /* identification */
  put16(&out[6], 0x0000);        /* flags/frag */
  out[8] = 64;                   /* TTL */
  out[9] = 6;                    /* protocol = TCP */
  put16(&out[10], 0x0000);       /* checksum (ignored) */
  put32(&out[12], 0x0a000001);   /* src ip 10.0.0.1 */
  put32(&out[16], 0x0a000002);   /* dst ip 10.0.0.2 */

  /* TCP header */
  uint8_t *tcp = out + ip_hdr_len;
  put16(&tcp[0], src_port);
  put16(&tcp[2], dst_port);
  put32(&tcp[4], seq);           /* seq */
  put32(&tcp[8], 0x00000000);    /* ack */
  tcp[12] = (5 << 4);            /* data offset = 5 (20 bytes) */
  tcp[13] = 0x18;                /* PSH + ACK */
  put16(&tcp[14], 0xffff);       /* window */
  put16(&tcp[16], 0x0000);       /* checksum (ignored) */
  put16(&tcp[18], 0x0000);       /* urgent */

  if (payload_len > 0)
    memcpy(out + ip_hdr_len + tcp_hdr_len, payload, payload_len);

  return total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* One-time init of a detection module we can drive directly. */
  if (g_ndpi == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    g_ndpi = ndpi_init_detection_module(ndpi_no_prefs);
    if (g_ndpi == NULL)
      return 0;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(g_ndpi, &all);
    ndpi_finalize_initalization(g_ndpi);
  }

  if (size < 1)
    return 0;

  /*
   * NEW ROUTE (H4): build an RTSP-over-TCP flow (dst port 554) whose first
   * packet is a DESCRIBE request carrying an Accept: header. This drives
   * ndpi_check_http_tcp -> (RTSP) rtsp_parse_packet_acceptline ->
   * ndpi_int_http_add_connection -> ndpi_http_check_content, arming the
   * extra-packet re-entry. Then we replay further packets through
   * ndpi_detection_process_packet / ndpi_process_extra_packet so that the
   * cached content_line / content_disposition_line pointers get re-read on a
   * fresh (possibly freed/overwritten) buffer.
   *
   * The fuzzer OWNS the RTSP method text and the header fields: we splice the
   * fuzz bytes into the request so mutations drive the content lines, instead
   * of hard-coding safe values.
   */

  /* Carve a control byte and use the rest as fuzz-owned header/body text. */
  uint8_t ctrl = data[0];
  const uint8_t *fuzz = data + 1;
  size_t fuzz_len = size - 1;

  /* Build a fuzz-owned RTSP request. Keep the method/URL line so the RTSP
     branch is taken, then splice fuzz bytes into the headers/body. */
  const char *req_head =
    "DESCRIBE rtsp://127.0.0.1/stream RTSP/1.0\r\n"
    "CSeq: 1\r\n"
    "Accept: application/sdp\r\n"
    "Content-Type: ";
  const char *mid =
    "\r\nContent-Disposition: attachment; filename=";
  const char *tail = "\r\n\r\n";

  size_t head_len = strlen(req_head);
  size_t mid_len  = strlen(mid);
  size_t tail_len = strlen(tail);

  /* Split the fuzz bytes into two chunks: content-type value and filename. */
  size_t half = fuzz_len / 2;
  size_t rest = fuzz_len - half;

  size_t payload1_cap = head_len + half + mid_len + rest + tail_len + 1;
  uint8_t *payload1 = (uint8_t *)malloc(payload1_cap);
  if (payload1 == NULL)
    return 0;

  size_t off = 0;
  memcpy(payload1 + off, req_head, head_len); off += head_len;
  if (half) { memcpy(payload1 + off, fuzz, half); off += half; }
  memcpy(payload1 + off, mid, mid_len); off += mid_len;
  if (rest) { memcpy(payload1 + off, fuzz + half, rest); off += rest; }
  memcpy(payload1 + off, tail, tail_len); off += tail_len;

  /* Sanitise embedded NULs away from header region so line parsing works
     (library treats payload as raw bytes; NULs just truncate line scanning). */
  int payload1_len = (int)off;

  /* Allocate a flow + id structs for this synthetic conversation. */
  struct ndpi_flow_struct *flow =
    (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  struct ndpi_id_struct *src =
    (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst =
    (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);

  if (flow == NULL || src == NULL || dst == NULL) {
    if (flow) ndpi_flow_free(flow);
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    free(payload1);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  uint8_t pktbuf[70000];
  uint64_t tick = 0;

  /* --- Packet 1: RTSP request (client -> server:554) --- */
  int plen = build_tcp_packet(pktbuf, (int)sizeof(pktbuf),
                              40000, 554, 1000,
                              payload1, payload1_len);
  if (plen > 0) {
    ndpi_detection_process_packet(g_ndpi, flow, pktbuf, (unsigned short)plen,
                                  tick++, src, dst);
  }

  /* We no longer need payload1 after the call: the library may have cached
     pointers INTO flow->packet.payload (which pointed at pktbuf, not here).
     Free it to encourage reuse of freed memory for the next build. */
  free(payload1);
  payload1 = NULL;

  /*
   * --- Extra packets: replay a few more segments to exercise the
   * ndpi_search_http_tcp_again / ndpi_process_extra_packet re-entry that
   * re-reads cached content lines. Build each one from fuzz bytes so the
   * replayed buffers differ from the first packet (prior buffer invalidated).
   */
  int n_extra = (ctrl & 0x07) + 1;  /* 1..8 extra packets */
  for (int i = 0; i < n_extra; i++) {
    /* Build a response-ish / arbitrary payload from fuzz bytes, direction
       alternating so both client->server and server->client are seen. */
    uint8_t body[512];
    const char *resp = "RTSP/1.0 200 OK\r\nContent-Type: ";
    size_t rlen = strlen(resp);
    size_t cap = sizeof(body);
    size_t p = 0;
    memcpy(body, resp, rlen); p = rlen;
    size_t take = fuzz_len;
    if (take > cap - p - 4) take = cap - p - 4;
    if (fuzz && take) { memcpy(body + p, fuzz, take); p += take; }
    body[p++] = '\r'; body[p++] = '\n';
    body[p++] = '\r'; body[p++] = '\n';

    uint16_t sp, dp;
    if (i & 1) { sp = 40000; dp = 554; }
    else       { sp = 554;   dp = 40000; }

    int xlen = build_tcp_packet(pktbuf, (int)sizeof(pktbuf),
                                sp, dp, 2000 + i * 100,
                                body, (int)p);
    if (xlen > 0) {
      ndpi_detection_process_packet(g_ndpi, flow, pktbuf,
                                    (unsigned short)xlen, tick++, src, dst);
    }
  }

  /* Finalise detection to drive giveup path as well. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(g_ndpi, flow, 1, &guessed);
  }

  ndpi_flow_free(flow);
  ndpi_free(src);
  ndpi_free(dst);

  return 0;
}
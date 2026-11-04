#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Globals that reader_util / ndpi example code expect to be defined. */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/*
 * H4: rtsp_parse_packet_acceptline.
 *
 * ROUTE: Build an RTSP-over-TCP flow (port 554) that carries RTSP request
 * lines plus an Accept: header. check_content_type_and_change_protocol /
 * ndpi_check_http_tcp reaches rtsp_parse_packet_acceptline, which calls
 * ndpi_int_http_add_connection -> ndpi_http_check_content (the faulting
 * frame). We then feed additional extra packets through the SAME flow so
 * that flow->extra_packets_func (ndpi_search_http_tcp_again) re-enters the
 * HTTP dissector over a fresh packet buffer while stale content_line /
 * content_disposition_line pointers from the earlier packet may still be
 * dereferenced -- the same dangling-pointer root cause.
 *
 * Unlike the reference harness this one DOES NOT write a pcap file and
 * replay it generically. Instead it constructs an in-library detection
 * module (ndpi_init_detection_module + ndpi_finalize_initalization) and
 * drives raw IPv4/TCP packets straight into ndpi_detection_process_packet,
 * manufacturing the RTSP dialect container in the harness and splicing the
 * fuzz bytes into the RTSP payload. This opens a route via the direct
 * detection API rather than through the pcap reader, exercising
 * ndpi_init_detection_module / ndpi_flow_malloc / ndpi_flow_free which the
 * accepted harnesses drive differently, and runs many short packets per
 * input with no temp files.
 */

static struct ndpi_detection_module_struct *g_ndpi = NULL;

static void init_once(void) {
  if (g_ndpi != NULL)
    return;
  g_ndpi = ndpi_init_detection_module();
  if (g_ndpi == NULL)
    return;
  NDPI_PROTOCOL_BITMASK all;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(g_ndpi, &all);
  ndpi_finalize_initalization(g_ndpi);
}

/* Minimal IPv4 + TCP header builder.
 * Returns total packet length, writes into out (assumed large enough). */
static unsigned short build_tcp_packet(uint8_t *out, size_t out_cap,
                                       u_int16_t sport, u_int16_t dport,
                                       const uint8_t *payload, size_t payload_len) {
  const size_t ip_hdr_len = 20;
  const size_t tcp_hdr_len = 20;
  if (payload_len > 1400)
    payload_len = 1400;
  size_t total = ip_hdr_len + tcp_hdr_len + payload_len;
  if (total > out_cap)
    return 0;

  memset(out, 0, ip_hdr_len + tcp_hdr_len);

  /* IPv4 header */
  out[0] = 0x45;                 /* version 4, IHL 5 */
  out[1] = 0x00;                 /* TOS */
  out[2] = (u_int8_t)((total >> 8) & 0xff);
  out[3] = (u_int8_t)(total & 0xff);
  out[4] = 0x00; out[5] = 0x01;  /* id */
  out[6] = 0x40; out[7] = 0x00;  /* flags/frag: DF */
  out[8] = 0x40;                 /* TTL */
  out[9] = 0x06;                 /* protocol = TCP */
  /* checksum left 0 (ndpi does not verify) */
  /* src addr 10.0.0.1 */
  out[12] = 10; out[13] = 0; out[14] = 0; out[15] = 1;
  /* dst addr 10.0.0.2 */
  out[16] = 10; out[17] = 0; out[18] = 0; out[19] = 2;

  /* TCP header */
  uint8_t *tcp = out + ip_hdr_len;
  tcp[0] = (u_int8_t)((sport >> 8) & 0xff);
  tcp[1] = (u_int8_t)(sport & 0xff);
  tcp[2] = (u_int8_t)((dport >> 8) & 0xff);
  tcp[3] = (u_int8_t)(dport & 0xff);
  tcp[4] = 0x00; tcp[5] = 0x00; tcp[6] = 0x00; tcp[7] = 0x01; /* seq */
  tcp[8] = 0x00; tcp[9] = 0x00; tcp[10] = 0x00; tcp[11] = 0x00; /* ack */
  tcp[12] = (u_int8_t)((tcp_hdr_len / 4) << 4); /* data offset */
  tcp[13] = 0x18;                 /* PSH|ACK */
  tcp[14] = 0xff; tcp[15] = 0xff; /* window */

  if (payload_len > 0)
    memcpy(out + ip_hdr_len + tcp_hdr_len, payload, payload_len);

  return (unsigned short)total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if (g_ndpi == NULL)
    return 0;

  /* Need a little input to carve the RTSP header text from. */
  if (size < 4)
    return 0;

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src = (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst = (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  if (src == NULL || dst == NULL) {
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    ndpi_flow_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* ---- Packet 1: the RTSP request carrying an Accept header. ----
   * We manufacture the RTSP dialect container and splice fuzz bytes into
   * the method/URL/header fields so the fuzzer starts inside the right
   * dialect. The fuzzer owns the method text and header body; we give it
   * the whole range (no clamping of the carved fields). */
  {
    /* Build an RTSP request payload. Keep fixed structural bits that steer
     * the dissector into the RTSP/HTTP branch, splice fuzz bytes into the
     * URL and the Accept header value. */
    uint8_t rtsp[2048];
    size_t p = 0;

    static const char method[] = "DESCRIBE rtsp://";
    memcpy(rtsp + p, method, sizeof(method) - 1);
    p += sizeof(method) - 1;

    /* URL host/path taken from fuzz bytes (first half). */
    size_t url_take = size / 2;
    if (url_take > 64) url_take = 64;
    for (size_t i = 0; i < url_take && p < sizeof(rtsp) - 1; i++) {
      uint8_t c = data[i];
      /* avoid embedding CR/LF in URL so the request line stays intact */
      if (c == '\r' || c == '\n' || c == ' ' || c == 0)
        c = '/';
      rtsp[p++] = c;
    }

    static const char line1_tail[] = " RTSP/1.0\r\n";
    if (p + sizeof(line1_tail) - 1 < sizeof(rtsp)) {
      memcpy(rtsp + p, line1_tail, sizeof(line1_tail) - 1);
      p += sizeof(line1_tail) - 1;
    }

    static const char accept_hdr[] = "Accept: application/";
    if (p + sizeof(accept_hdr) - 1 < sizeof(rtsp)) {
      memcpy(rtsp + p, accept_hdr, sizeof(accept_hdr) - 1);
      p += sizeof(accept_hdr) - 1;
    }

    /* Accept value from fuzz bytes (second half). */
    size_t acc_start = size / 2;
    for (size_t i = acc_start; i < size && p < sizeof(rtsp) - 1; i++) {
      uint8_t c = data[i];
      if (c == '\r' || c == '\n' || c == 0)
        c = '.';
      rtsp[p++] = c;
    }

    static const char hdr_tail[] = "\r\n"
      "Content-Type: application/sdp\r\n"
      "Content-Disposition: attachment; filename=payload.bin\r\n"
      "CSeq: 1\r\n\r\n";
    if (p + sizeof(hdr_tail) - 1 < sizeof(rtsp)) {
      memcpy(rtsp + p, hdr_tail, sizeof(hdr_tail) - 1);
      p += sizeof(hdr_tail) - 1;
    }

    uint8_t pkt[2048];
    unsigned short plen = build_tcp_packet(pkt, sizeof(pkt),
                                           40000, 554, rtsp, p);
    if (plen >= 20) {
      struct pcap_pkthdr dummy; /* not used by process_packet */
      (void)dummy;
      ndpi_detection_process_packet(g_ndpi, flow, pkt, plen,
                                    (u_int64_t)1000, src, dst);
    }
  }

  /* ---- Packets 2..N: extra packets to drive the re-entrant
   * ndpi_search_http_tcp_again path over fresh buffers while flow still
   * holds line pointers from packet 1. The payload bodies here are varied
   * by the fuzzer so the extra-packet replay exercises stale state. ---- */
  for (int round = 0; round < 4; round++) {
    uint8_t body[512];
    size_t blen = 0;

    /* Make some extra packets look like RTSP responses, others like a
     * continuation / HTTP, to vary the branch inside the extra-packet
     * handler. */
    if ((round & 1) == 0) {
      static const char resp[] = "RTSP/1.0 200 OK\r\nContent-Type: application/";
      memcpy(body, resp, sizeof(resp) - 1);
      blen = sizeof(resp) - 1;
    } else {
      static const char resp[] = "HTTP/1.1 200 OK\r\nContent-Disposition: attachment; filename=";
      memcpy(body, resp, sizeof(resp) - 1);
      blen = sizeof(resp) - 1;
    }

    /* Splice fuzz bytes (offset by round) into the response body. */
    size_t off = (size_t)round * 7;
    for (size_t i = off; i < size && blen < sizeof(body) - 4; i++) {
      uint8_t c = data[i];
      if (c == '\r' || c == '\n' || c == 0)
        c = 'z';
      body[blen++] = c;
    }
    if (blen + 4 < sizeof(body)) {
      body[blen++] = '\r'; body[blen++] = '\n';
      body[blen++] = '\r'; body[blen++] = '\n';
    }

    uint8_t pkt[1024];
    /* Reverse direction for some rounds (server->client) to vary flow dir. */
    u_int16_t sp = (round & 1) ? 554 : 40000;
    u_int16_t dp = (round & 1) ? 40000 : 554;
    unsigned short plen = build_tcp_packet(pkt, sizeof(pkt), sp, dp, body, blen);
    if (plen >= 20) {
      ndpi_detection_process_packet(g_ndpi, flow, pkt, plen,
                                    (u_int64_t)(2000 + round), src, dst);
    }
  }

  /* Finalize: give up to exercise the reconcile/giveup paths over the flow
   * state produced above. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(g_ndpi, flow, 1, &guessed);
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_flow_free(flow);
  return 0;
}
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>
#include <errno.h>

/* Globals the reader_util.c expects (same as reference target) */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/*
 * H3: ndpi_int_http_add_connection.
 *
 * Route: build an HTTP request flow directly (GET /x HTTP/1.1 + Content-Type),
 * drive it through ndpi_detection_process_packet, which internally reaches
 * ndpi_check_http_tcp -> ndpi_int_http_add_connection (first packet, sets
 * extra_packets_func = ndpi_search_http_tcp_again). Then feed additional
 * packets to the SAME flow, which re-enter via ndpi_process_extra_packet ->
 * ndpi_search_http_tcp_again -> ndpi_check_http_tcp -> ndpi_int_http_add_connection
 * -> ndpi_http_check_content over possibly-stale content_line pointers.
 *
 * This harness drives the detection engine DIRECTLY (ndpi_detection_process_packet
 * on a self-constructed flow), not through the pcap/workflow wrapper, so it opens
 * a distinct route into the region, and it carves the request/header bytes from
 * the fuzz input so libFuzzer controls them.
 */

static struct ndpi_detection_module_struct *g_ndpi = NULL;

static void init_once(void) {
  if(g_ndpi == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    g_ndpi = ndpi_init_detection_module(ndpi_no_prefs);
    if(g_ndpi == NULL)
      return;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(g_ndpi, &all);
    ndpi_finalize_initalization(g_ndpi);
  }
}

/* Build a minimal IPv4 + TCP packet carrying the given payload.
   Returns total length written into out (caller supplies big enough buffer). */
static unsigned short build_tcp_packet(uint8_t *out, size_t out_cap,
                                       const uint8_t *payload, size_t payload_len,
                                       u_int16_t sport, u_int16_t dport,
                                       u_int32_t seq) {
  const size_t ip_hl = 20;
  const size_t tcp_hl = 20;
  size_t total = ip_hl + tcp_hl + payload_len;
  if(total > out_cap) {
    payload_len = out_cap - ip_hl - tcp_hl;
    total = ip_hl + tcp_hl + payload_len;
  }
  memset(out, 0, ip_hl + tcp_hl);

  /* IPv4 header */
  out[0] = 0x45;                 /* version 4, ihl 5 */
  out[1] = 0x00;                 /* tos */
  out[2] = (u_int8_t)((total >> 8) & 0xff);
  out[3] = (u_int8_t)(total & 0xff);
  out[4] = 0x00; out[5] = 0x01;  /* id */
  out[6] = 0x40; out[7] = 0x00;  /* flags/frag */
  out[8] = 0x40;                 /* ttl */
  out[9] = 0x06;                 /* protocol TCP */
  /* checksum left zero */
  out[12] = 10; out[13] = 0; out[14] = 0; out[15] = 1;   /* src ip */
  out[16] = 10; out[17] = 0; out[18] = 0; out[19] = 2;   /* dst ip */

  /* TCP header */
  uint8_t *tcp = out + ip_hl;
  tcp[0] = (u_int8_t)((sport >> 8) & 0xff);
  tcp[1] = (u_int8_t)(sport & 0xff);
  tcp[2] = (u_int8_t)((dport >> 8) & 0xff);
  tcp[3] = (u_int8_t)(dport & 0xff);
  tcp[4] = (u_int8_t)((seq >> 24) & 0xff);
  tcp[5] = (u_int8_t)((seq >> 16) & 0xff);
  tcp[6] = (u_int8_t)((seq >> 8) & 0xff);
  tcp[7] = (u_int8_t)(seq & 0xff);
  /* ack 0 */
  tcp[12] = 0x50;                /* data offset 5 (20 bytes), no options */
  tcp[13] = 0x18;               /* PSH|ACK */
  tcp[14] = 0xff; tcp[15] = 0xff; /* window */
  /* checksum/urgent left zero */

  if(payload_len > 0)
    memcpy(out + ip_hl + tcp_hl, payload, payload_len);

  return (unsigned short)total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if(g_ndpi == NULL)
    return 0;

  /* Carve: first byte selects how many extra packets to feed (0..7),
     rest of the input is the HTTP header material the fuzzer controls. */
  if(size < 1)
    return 0;

  u_int8_t extra_pkts = (u_int8_t)(data[0] & 0x07);
  const uint8_t *body = data + 1;
  size_t body_len = size - 1;

  /* Build first-packet payload: an HTTP request whose method line forces
     ndpi_check_http_tcp into the request branch, followed by fuzzer-controlled
     header bytes (Content-Type / Content-Disposition carved from fuzz input). */
  static const char req_prefix[] =
    "GET /x HTTP/1.1\r\nContent-Type: ";
  /* Keep a bounded payload buffer. */
  char payload0[2048];
  size_t p = 0;
  size_t prefix_len = sizeof(req_prefix) - 1;
  if(prefix_len > sizeof(payload0)) prefix_len = sizeof(payload0);
  memcpy(payload0, req_prefix, prefix_len);
  p = prefix_len;

  /* Splice fuzzer bytes as the content-type value (these feed content_line). */
  size_t take = body_len;
  if(take > 512) take = 512;
  if(p + take > sizeof(payload0)) take = sizeof(payload0) - p;
  memcpy(payload0 + p, body, take);
  p += take;

  /* Terminate with a Content-Disposition header (feeds content_disposition_line)
     then end of headers. */
  static const char mid[] = "\r\nContent-Disposition: attachment; filename=";
  size_t mid_len = sizeof(mid) - 1;
  if(p + mid_len <= sizeof(payload0)) {
    memcpy(payload0 + p, mid, mid_len);
    p += mid_len;
  }
  /* Splice a second slice of fuzzer bytes as the filename. */
  size_t take2 = body_len > take ? (body_len - take) : 0;
  if(take2 > 128) take2 = 128;
  if(p + take2 > sizeof(payload0)) take2 = sizeof(payload0) - p;
  if(take2 > 0) {
    memcpy(payload0 + p, body + take, take2);
    p += take2;
  }
  static const char eoh[] = "\r\n\r\n";
  size_t eoh_len = sizeof(eoh) - 1;
  if(p + eoh_len <= sizeof(payload0)) {
    memcpy(payload0 + p, eoh, eoh_len);
    p += eoh_len;
  }

  /* Allocate flow + id structs. */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if(flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src = (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst = (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  if(src == NULL || dst == NULL) {
    if(src) ndpi_free(src);
    if(dst) ndpi_free(dst);
    ndpi_flow_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* First packet: must be processed from its own freshly allocated buffer
     (mimicking the exact-size buffer the reference harness uses) so that any
     stale-pointer lifetime mismatch across packets is exposed. */
  {
    uint8_t *pktbuf = (uint8_t *)malloc(2048);
    if(pktbuf) {
      unsigned short plen = build_tcp_packet(pktbuf, 2048,
                                             (const uint8_t *)payload0, p,
                                             12345, 80, 1000);
      ndpi_detection_process_packet(g_ndpi, flow, pktbuf, plen,
                                    (u_int64_t)1, src, dst);
      free(pktbuf); /* free the buffer the line pointers were parsed from */
    }
  }

  /* Subsequent packets re-enter via ndpi_process_extra_packet ->
     ndpi_search_http_tcp_again -> ndpi_int_http_add_connection, re-running the
     content-line checks while the original parse buffer is gone. Each uses a
     freshly allocated, then freed, buffer to keep buffer lifetimes tight. */
  for(u_int8_t i = 0; i < extra_pkts; i++) {
    /* Build a small follow-up payload, part fuzzer-controlled. */
    char payload[512];
    size_t q = 0;
    static const char cont[] = "Content-Type: ";
    size_t cl = sizeof(cont) - 1;
    memcpy(payload, cont, cl);
    q = cl;
    size_t off = (size_t)i * 32;
    size_t t = 0;
    if(body_len > off) {
      t = body_len - off;
      if(t > 200) t = 200;
      if(q + t > sizeof(payload)) t = sizeof(payload) - q;
      memcpy(payload + q, body + off, t);
      q += t;
    }
    static const char end2[] = "\r\n\r\n";
    size_t e2 = sizeof(end2) - 1;
    if(q + e2 <= sizeof(payload)) {
      memcpy(payload + q, end2, e2);
      q += e2;
    }

    uint8_t *pktbuf = (uint8_t *)malloc(1024);
    if(!pktbuf)
      break;
    unsigned short plen = build_tcp_packet(pktbuf, 1024,
                                           (const uint8_t *)payload, q,
                                           12345, 80, (u_int32_t)(1000 + (i + 1) * 500));
    ndpi_detection_process_packet(g_ndpi, flow, pktbuf, plen,
                                  (u_int64_t)(2 + i), src, dst);
    free(pktbuf);
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_flow_free(flow);
  return 0;
}
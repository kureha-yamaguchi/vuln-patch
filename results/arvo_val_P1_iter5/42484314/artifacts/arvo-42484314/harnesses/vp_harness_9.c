#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

/*
 * H4: rtsp_parse_packet_acceptline route.
 *
 * Instead of driving the pcap reader generically (which re-finds the known
 * crash through ndpi_workflow_process_packet), this harness opens a NEW route
 * into the touched region by calling the LOW-LEVEL public detection API
 * directly:
 *
 *   ndpi_init_detection_module / ndpi_set_protocol_detection_bitmask2 /
 *   ndpi_finalize_initalization / ndpi_detection_process_packet /
 *   ndpi_flow_free / ndpi_exit_detection_module
 *
 * None of these (other than the two already-covered setup calls) are called by
 * the accepted pcap-reader harness, so the route in is distinct. We build the
 * raw IPv4/TCP packets ourselves and submit them to the same flow object across
 * multiple ndpi_detection_process_packet() invocations, re-allocating the
 * packet buffer each time so the previous packet's payload is freed. The
 * Accept / Content-Disposition / Content-Type header values are carved from the
 * fuzz bytes so the fuzzer can steer rtsp_parse_packet_acceptline.
 */

static struct ndpi_detection_module_struct *g_ndpi = NULL;

static void init_once(void) {
  if (g_ndpi != NULL) return;
  g_ndpi = ndpi_init_detection_module(ndpi_no_prefs);
  if (g_ndpi == NULL) return;
  NDPI_PROTOCOL_BITMASK all;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(g_ndpi, &all);
  ndpi_finalize_initalization(g_ndpi);
}

/* Build an IPv4 + TCP packet with the given TCP payload. Returns malloc'd
 * buffer and sets *out_len. Caller frees. */
static uint8_t *build_ip_tcp(const char *payload, size_t payload_len,
                             uint16_t sport, uint16_t dport,
                             int from_client, size_t *out_len) {
  size_t ip_hdr = 20, tcp_hdr = 20;
  size_t total = ip_hdr + tcp_hdr + payload_len;
  if (total > 0xffff) { *out_len = 0; return NULL; }
  uint8_t *buf = (uint8_t *)malloc(total);
  if (!buf) { *out_len = 0; return NULL; }
  memset(buf, 0, total);

  /* IPv4 header */
  buf[0] = 0x45;                    /* version 4, IHL 5 */
  buf[1] = 0x00;                    /* TOS */
  buf[2] = (uint8_t)((total >> 8) & 0xff);
  buf[3] = (uint8_t)(total & 0xff);
  buf[4] = 0x00; buf[5] = 0x01;     /* id */
  buf[6] = 0x40; buf[7] = 0x00;     /* flags/frag (DF) */
  buf[8] = 0x40;                    /* TTL */
  buf[9] = 0x06;                    /* protocol TCP */
  buf[10] = 0; buf[11] = 0;         /* checksum (ignored) */
  /* src/dst addresses -- keep stable across both directions of one flow */
  uint32_t cli = 0x0a000001; /* 10.0.0.1 */
  uint32_t srv = 0x0a000002; /* 10.0.0.2 */
  uint32_t sa = from_client ? cli : srv;
  uint32_t da = from_client ? srv : cli;
  buf[12] = (sa >> 24) & 0xff; buf[13] = (sa >> 16) & 0xff;
  buf[14] = (sa >> 8) & 0xff;  buf[15] = sa & 0xff;
  buf[16] = (da >> 24) & 0xff; buf[17] = (da >> 16) & 0xff;
  buf[18] = (da >> 8) & 0xff;  buf[19] = da & 0xff;

  /* TCP header */
  uint8_t *tcp = buf + ip_hdr;
  uint16_t s = from_client ? sport : dport;
  uint16_t d = from_client ? dport : sport;
  tcp[0] = (s >> 8) & 0xff; tcp[1] = s & 0xff;
  tcp[2] = (d >> 8) & 0xff; tcp[3] = d & 0xff;
  tcp[4] = 0; tcp[5] = 0; tcp[6] = 0; tcp[7] = 0x01; /* seq */
  tcp[8] = 0; tcp[9] = 0; tcp[10] = 0; tcp[11] = 0;  /* ack */
  tcp[12] = 0x50;                                    /* data offset 5 */
  tcp[13] = 0x18;                                    /* PSH|ACK */
  tcp[14] = 0xff; tcp[15] = 0xff;                    /* window */
  tcp[16] = 0; tcp[17] = 0;                          /* checksum */
  tcp[18] = 0; tcp[19] = 0;                          /* urgent */

  if (payload_len)
    memcpy(buf + ip_hdr + tcp_hdr, payload, payload_len);

  *out_len = total;
  return buf;
}

/* Submit one packet to the detection engine on flow, re-allocating the buffer
 * so the previous packet's payload memory is freed afterward. */
static void submit(struct ndpi_flow_struct *flow,
                   struct ndpi_id_struct *src, struct ndpi_id_struct *dst,
                   const char *payload, size_t payload_len,
                   uint16_t sport, uint16_t dport, int from_client,
                   uint64_t tick) {
  size_t len = 0;
  uint8_t *pkt = build_ip_tcp(payload, payload_len, sport, dport, from_client, &len);
  if (!pkt) return;
  /* copy into an exact-size buffer so ASAN catches over-reads, and so the
   * memory backing the payload is freed when we return (stale descriptors). */
  uint8_t *exact = (uint8_t *)malloc(len);
  if (!exact) { free(pkt); return; }
  memcpy(exact, pkt, len);
  free(pkt);
  ndpi_detection_process_packet(g_ndpi, flow, exact, (unsigned short)len, tick,
                                src, dst);
  free(exact);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if (g_ndpi == NULL) return 0;

  /* Carve two variable fields from the fuzz bytes:
   *   - disposition value (goes in packet 1's Content-Disposition)
   *   - accept value       (goes in packet 2's Accept header)
   * Give the fuzzer the full range for both. */
  size_t half = size / 2;
  const uint8_t *disp = data;
  size_t disp_len = half;
  const uint8_t *acc = data + half;
  size_t acc_len = size - half;

  /* Clamp copy sizes to a sane upper bound to keep per-input work small. */
  if (disp_len > 512) disp_len = 512;
  if (acc_len > 512) acc_len = 512;

  /* Allocate flow + id structs for a single flow reused across packets. */
  struct ndpi_flow_struct *flow =
    (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!flow) return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src =
    (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst =
    (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  if (!src || !dst) {
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    ndpi_flow_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  uint16_t sport = 49152, dport = 80;

  /* ---- Packet 1: HTTP GET request carrying Content-Disposition.
   * This populates packet->content_disposition_line (ptr into THIS packet's
   * freed-after-return payload). It is a long attachment filename so the later
   * strncmp path trusts len > sizeof("attachment; filename") + ATTACHMENT_LEN. */
  {
    char p1[2048];
    int n = 0;
    n += snprintf(p1 + n, sizeof(p1) - n,
                  "GET / HTTP/1.1\r\n"
                  "Host: example.com\r\n"
                  "Content-Type: application/octet-stream\r\n"
                  "Content-Disposition: attachment; filename=\"");
    /* splice fuzzed disposition bytes (stripped of CR/LF/NUL) */
    for (size_t i = 0; i < disp_len && n < (int)sizeof(p1) - 64; i++) {
      char c = (char)disp[i];
      if (c == '\r' || c == '\n' || c == '\0') c = 'A';
      p1[n++] = c;
    }
    /* ensure the disposition is long enough to pass the length guards */
    while (n < (int)sizeof(p1) - 64 &&
           n < 160 /* > sizeof("attachment; filename")+ATTACHMENT_LEN margin */) {
      p1[n++] = 'X';
    }
    n += snprintf(p1 + n, sizeof(p1) - n, "\"\r\n\r\n");
    submit(flow, src, dst, p1, (size_t)n, sport, dport, 1 /*client*/, 1000);
  }

  /* ---- Packet 2: server HTTP response completing stage, to drive detection
   * into the extra-packet / content-check machinery. */
  {
    const char *p2 =
      "HTTP/1.1 200 OK\r\n"
      "Server: test\r\n"
      "Content-Type: text/html\r\n"
      "Content-Length: 0\r\n"
      "\r\n";
    submit(flow, src, dst, p2, strlen(p2), sport, dport, 0 /*server*/, 2000);
  }

  /* ---- Packet 3: a NEW request on the same 5-tuple carrying an
   * 'Accept: application/x-rtsp-tunnelled' header plus a Content-Type but NO
   * Content-Disposition. This is the RTSP-over-HTTP tunnelling variant: it is
   * meant to reach rtsp_parse_packet_acceptline, which reads packet->accept_line
   * and, on a match, calls ndpi_int_http_add_connection -> ndpi_http_check_content,
   * which trusts the STALE content_disposition_line from packet 1 (now freed).
   * The Accept value is fuzzer-controlled. */
  {
    char p3[2048];
    int n = 0;
    n += snprintf(p3 + n, sizeof(p3) - n,
                  "GET / HTTP/1.1\r\n"
                  "Host: example.com\r\n"
                  "Content-Type: application/octet-stream\r\n"
                  "Accept: ");
    /* default to the RTSP-tunnelled mime, but let the fuzzer override via bytes */
    if (acc_len == 0) {
      n += snprintf(p3 + n, sizeof(p3) - n, "application/x-rtsp-tunnelled");
    } else {
      for (size_t i = 0; i < acc_len && n < (int)sizeof(p3) - 16; i++) {
        char c = (char)acc[i];
        if (c == '\r' || c == '\n' || c == '\0') c = 'a';
        p3[n++] = c;
      }
    }
    n += snprintf(p3 + n, sizeof(p3) - n, "\r\n\r\n");
    submit(flow, src, dst, p3, (size_t)n, sport, dport, 1 /*client*/, 3000);
  }

  /* ---- Packets 4+: a few more same-flow requests with Content-Type and no
   * disposition, exercising the extra-packet re-entry across freed buffers. */
  for (int i = 0; i < 3; i++) {
    const char *p =
      "GET /next HTTP/1.1\r\n"
      "Host: example.com\r\n"
      "Content-Type: application/x-executable\r\n"
      "Accept: application/x-rtsp-tunnelled\r\n"
      "\r\n";
    submit(flow, src, dst, p, strlen(p), sport, dport, 1, 4000 + (uint64_t)i);
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_flow_free(flow);
  return 0;
}
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

/* ---- globals the reader_util expects, kept harmless here ---- */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;

static struct ndpi_detection_module_struct *module = NULL;

/* Build a minimal IPv4/TCP packet into buf. Returns total length. */
static int build_tcp_packet(uint8_t *buf, int bufcap,
                            uint32_t saddr, uint32_t daddr,
                            uint16_t sport, uint16_t dport,
                            uint32_t seq,
                            const uint8_t *payload, int payload_len) {
  int ip_hl = 20, tcp_hl = 20;
  int total = ip_hl + tcp_hl + payload_len;
  if (total > bufcap) return -1;
  memset(buf, 0, ip_hl + tcp_hl);

  /* IPv4 header */
  buf[0] = 0x45;                       /* version 4, IHL 5 */
  buf[1] = 0x00;                       /* tos */
  buf[2] = (total >> 8) & 0xff;        /* total length */
  buf[3] = total & 0xff;
  buf[4] = 0; buf[5] = 0;              /* id */
  buf[6] = 0x40; buf[7] = 0x00;        /* flags/frag */
  buf[8] = 64;                         /* ttl */
  buf[9] = 6;                          /* protocol = TCP */
  buf[10] = 0; buf[11] = 0;            /* checksum (ignored) */
  memcpy(&buf[12], &saddr, 4);
  memcpy(&buf[16], &daddr, 4);

  /* TCP header */
  uint8_t *t = buf + ip_hl;
  t[0] = (sport >> 8) & 0xff; t[1] = sport & 0xff;
  t[2] = (dport >> 8) & 0xff; t[3] = dport & 0xff;
  t[4] = (seq >> 24) & 0xff; t[5] = (seq >> 16) & 0xff;
  t[6] = (seq >> 8) & 0xff;  t[7] = seq & 0xff;
  /* ack */
  t[8] = 0; t[9] = 0; t[10] = 0; t[11] = 0;
  t[12] = (tcp_hl / 4) << 4;           /* data offset */
  t[13] = 0x18;                        /* PSH + ACK */
  t[14] = 0xff; t[15] = 0xff;          /* window */
  t[16] = 0; t[17] = 0;                /* checksum */
  t[18] = 0; t[19] = 0;                /* urgptr */

  if (payload_len > 0 && payload)
    memcpy(buf + ip_hl + tcp_hl, payload, payload_len);

  return total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) return 0;

  /* initialise library once */
  if (module == NULL) {
    module = ndpi_init_detection_module(ndpi_no_prefs);
    if (module == NULL) return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }

  /*
   * Carve controlling fields from the fuzz bytes:
   *   - header field lengths for Authorization / Forwarded / Server in packet 1
   *   - the raw header bytes themselves
   * Give the fuzzer the whole range of these lengths (no clamp to "safe").
   */
  uint16_t alen = data[0] | ((uint16_t)data[1] << 8); /* authorization value len */
  uint16_t flen = data[2] | ((uint16_t)data[3] << 8); /* forwarded value len */
  uint16_t slen = data[4] | ((uint16_t)data[5] << 8); /* server value len */
  uint8_t  variant = data[6];                         /* branch selector */
  const uint8_t *rest = data + 7;
  size_t rest_len = size - 7;

  /* flow + id structs owned by us (not the reader) */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!flow) return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src = ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  if (!src || !dst) {
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    ndpi_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  uint32_t saddr = 0x0100000a; /* 10.0.0.1 */
  uint32_t daddr = 0x0200000a; /* 10.0.0.2 */
  uint16_t sport = 12345;
  uint16_t dport = 80;

  /* ---- Build packet 1 payload: a GET request carrying the "missed" header fields.
   *      These lines are stored by ndpi_parse_packet_line_info into persistent
   *      slots (authorization_line, forwarded_line, server_line) that the reset
   *      path does not clear.  The value bytes come from the fuzz input; the
   *      lengths come straight from the carved 16-bit fields (unclamped). ---- */
  {
    /* cap each value to what the fuzz payload can supply so we don't read OOB */
    size_t cap = rest_len;
    size_t a = alen; if (a > cap) a = cap;
    size_t f = flen; if (f > cap) f = cap;
    size_t s = slen; if (s > cap) s = cap;

    char *req = malloc(2048 + a + f + s);
    if (!req) {
      ndpi_free(src); ndpi_free(dst); ndpi_free(flow);
      return 0;
    }
    int off = 0;
    off += sprintf(req + off, "GET /index.html HTTP/1.1\r\n");
    off += sprintf(req + off, "Host: example.org\r\n");

    off += sprintf(req + off, "Authorization: ");
    if (a) { memcpy(req + off, rest, a); off += (int)a; }
    off += sprintf(req + off, "\r\n");

    off += sprintf(req + off, "Forwarded: ");
    if (f) { memcpy(req + off, rest, f); off += (int)f; }
    off += sprintf(req + off, "\r\n");

    off += sprintf(req + off, "Server: ");
    if (s) { memcpy(req + off, rest, s); off += (int)s; }
    off += sprintf(req + off, "\r\n");

    /* sanitize embedded NUL/CR into printable so lines stay well formed-ish;
       keep it fast, the point is the stale slot not the content */
    for (int i = 0; i < off; i++)
      if (req[i] == '\0') req[i] = 'x';

    off += sprintf(req + off, "Content-Type: text/plain\r\n");
    off += sprintf(req + off, "\r\n");

    uint8_t pktbuf[4096];
    int plen = build_tcp_packet(pktbuf, sizeof(pktbuf),
                                saddr, daddr, sport, dport,
                                1000, (uint8_t *)req, off);
    free(req);
    if (plen > 0) {
      ndpi_detection_process_packet(module, flow, pktbuf, (unsigned short)plen,
                                    1, src, dst);
    }
  }

  /* ---- Packets 2..5 of the SAME flow: HTTP requests/responses WITHOUT the
   *      Authorization/Forwarded/Server fields.  Extra-packet processing
   *      (ndpi_search_http_tcp_again -> ndpi_check_http_tcp ->
   *       check_content_type_and_change_protocol / ndpi_int_http_add_connection)
   *      re-enters the HTTP code; any slot the reset path missed still points
   *      into packet 1's buffer, which we freed after that call. ---- */
  for (int n = 0; n < 5; n++) {
    const char *follow;
    if ((variant & 1) && (n & 1)) {
      /* response branch (payload begins with "HTTP/1.") -> H1-ish response path */
      follow =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/octet-stream\r\n"
        "Content-Length: 3\r\n"
        "\r\nabc";
    } else {
      /* another plain request with a Content-Type (gate), no stale headers */
      follow =
        "GET /next HTTP/1.1\r\n"
        "Host: example.org\r\n"
        "Content-Type: audio/mpeg\r\n"
        "\r\n";
    }

    uint8_t pktbuf[4096];
    int plen = build_tcp_packet(pktbuf, sizeof(pktbuf),
                                saddr, daddr, sport, dport,
                                2000 + (uint32_t)n * 100,
                                (const uint8_t *)follow,
                                (int)strlen(follow));
    if (plen > 0) {
      ndpi_detection_process_packet(module, flow, pktbuf, (unsigned short)plen,
                                    2 + n, src, dst);
    }
  }

  /* free only what we own; module is persistent */
  ndpi_free(src);
  ndpi_free(dst);
  ndpi_free(flow);

  return 0;
}
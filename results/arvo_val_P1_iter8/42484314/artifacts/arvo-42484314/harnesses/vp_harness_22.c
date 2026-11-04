#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

/* globals some ndpi builds expect */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;

static struct ndpi_detection_module_struct *g_ndpi = NULL;

static void init_once(void) {
  if (g_ndpi) return;
  g_ndpi = ndpi_init_detection_module();
  if (!g_ndpi) return;
  NDPI_PROTOCOL_BITMASK all;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(g_ndpi, &all);
  ndpi_finalize_initalization(g_ndpi);
}

/* Build a minimal IPv4 + TCP packet carrying `payload`. Returns length. */
static int build_pkt(uint8_t *buf, size_t buflen,
                     const uint8_t *payload, size_t payload_len,
                     uint16_t sport, uint16_t dport) {
  size_t iphdr = 20, tcphdr = 20;
  size_t total = iphdr + tcphdr + payload_len;
  if (total > buflen) return -1;
  memset(buf, 0, iphdr + tcphdr);

  /* IPv4 header */
  buf[0] = 0x45;                 /* version 4, ihl 5 */
  buf[1] = 0x00;
  buf[2] = (total >> 8) & 0xff;  /* total length */
  buf[3] = total & 0xff;
  buf[8] = 64;                   /* ttl */
  buf[9] = 6;                    /* protocol = TCP */
  /* src 1.2.3.4 dst 5.6.7.8 */
  buf[12] = 1; buf[13] = 2; buf[14] = 3; buf[15] = 4;
  buf[16] = 5; buf[17] = 6; buf[18] = 7; buf[19] = 8;

  /* TCP header */
  uint8_t *t = buf + iphdr;
  t[0] = (sport >> 8) & 0xff; t[1] = sport & 0xff;
  t[2] = (dport >> 8) & 0xff; t[3] = dport & 0xff;
  /* seq / ack left zero */
  t[12] = (5 << 4);              /* data offset 5 (20 bytes) */
  t[13] = 0x18;                  /* PSH|ACK */

  if (payload_len)
    memcpy(buf + iphdr + tcphdr, payload, payload_len);

  return (int)total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if (!g_ndpi) return 0;
  if (size < 4) return 0;

  /* Carve a small header: first 2 bytes choose how many "extra" replay
     packets we push through the flow (0..7), and how much of the fuzz
     payload becomes header-field bytes. Give libFuzzer the whole range. */
  unsigned n_extra = data[0] & 0x07;          /* re-entry count */
  unsigned frag = data[1];                    /* splice control */
  const uint8_t *body = data + 2;
  size_t body_len = size - 2;

  /* Build the H3 scaffold: a one-line GET request so http_stage advances
     and ndpi_int_http_add_connection installs extra_packets_func, with a
     Content-Type header so ndpi_http_check_content runs over content_line.
     The fuzzer owns the request-URL and header-value bytes via `body`. */

  /* request-url slice from body */
  size_t url_len = (body_len ? (frag % (body_len + 1)) : 0);
  if (url_len > 64) url_len = 64;
  const uint8_t *url = body;
  const uint8_t *hdr = body + url_len;
  size_t hdr_len = body_len - url_len;
  if (hdr_len > 128) hdr_len = 128;

  /* Compose first HTTP request packet payload */
  char req[512];
  int rp = 0;
  rp += snprintf(req + rp, sizeof(req) - rp, "GET /");
  for (size_t i = 0; i < url_len && rp < (int)sizeof(req) - 2; i++) {
    char c = (char)url[i];
    if (c == '\r' || c == '\n' || c == ' ' || c == 0) c = 'a';
    req[rp++] = c;
  }
  rp += snprintf(req + rp, sizeof(req) - rp, " HTTP/1.1\r\n");
  rp += snprintf(req + rp, sizeof(req) - rp, "Host: x.example\r\n");
  /* Content-Type header whose value is fuzzer-controlled. Prefix with
     "application/" so ndpi_http_check_content's content_line branch runs. */
  rp += snprintf(req + rp, sizeof(req) - rp, "Content-Type: application/");
  for (size_t i = 0; i < hdr_len && rp < (int)sizeof(req) - 64; i++) {
    char c = (char)hdr[i];
    if (c == '\r' || c == '\n' || c == 0) c = 'x';
    req[rp++] = c;
  }
  rp += snprintf(req + rp, sizeof(req) - rp, "\r\n");
  /* Also emit a Content-Disposition attachment header to drive the
     strncmp() site in ndpi_http_check_content directly. */
  rp += snprintf(req + rp, sizeof(req) - rp,
                 "Content-Disposition: attachment; filename=f.exe\r\n\r\n");

  /* Allocate a fresh flow (owned by us, freed at end). */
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

  uint64_t tick = 1;

  /* Packet 1: the GET request. Each packet gets its OWN heap buffer that we
     free immediately after processing — this reproduces the lifetime model
     where content_line.ptr may dangle into a freed prior buffer when
     extra_packets_func re-enters on later packets. */
  {
    size_t plen = (size_t)rp;
    size_t need = 20 + 20 + plen;
    uint8_t *pkt = (uint8_t *)malloc(need);
    if (pkt) {
      int tot = build_pkt(pkt, need, (const uint8_t *)req, plen, 1234, 80);
      if (tot > 0)
        ndpi_detection_process_packet(g_ndpi, flow, pkt, (unsigned short)tot,
                                      tick++, src, dst);
      free(pkt);  /* free the buffer the dissector parsed line pointers from */
    }
  }

  /* Extra packets: re-enter extra_packets_func (ndpi_search_http_tcp_again)
     over fresh, independently-allocated buffers, so any stale content_line
     pointer from packet 1 is dereferenced against freed memory. The body
     bytes of these packets are fuzzer-controlled. */
  for (unsigned k = 0; k < n_extra; k++) {
    /* Build a follow-up payload: let it carry a Content-Type too so the
       check re-runs; fuzzer bytes fill the value. */
    char xp[512];
    int xi = 0;
    xi += snprintf(xp + xi, sizeof(xp) - xi,
                   "HTTP/1.1 200 OK\r\nContent-Type: application/");
    for (size_t i = 0; i < hdr_len && xi < (int)sizeof(xp) - 64; i++) {
      char c = (char)hdr[(i + k) % (hdr_len ? hdr_len : 1)];
      if (c == '\r' || c == '\n' || c == 0) c = 'v';
      xp[xi++] = c;
    }
    xi += snprintf(xp + xi, sizeof(xp) - xi,
                   "\r\nContent-Disposition: attachment; filename=g.dll\r\n\r\n");

    size_t plen = (size_t)xi;
    size_t need = 20 + 20 + plen;
    uint8_t *pkt = (uint8_t *)malloc(need);
    if (!pkt) break;
    int tot = build_pkt(pkt, need, (const uint8_t *)xp, plen, 80, 1234);
    if (tot > 0)
      ndpi_detection_process_packet(g_ndpi, flow, pkt, (unsigned short)tot,
                                    tick++, src, dst);
    free(pkt);
  }

  /* Finalize detection. */
  u_int8_t guessed = 0;
  ndpi_protocol res = ndpi_detection_giveup(g_ndpi, flow, 1, &guessed);

  /* Metamorphic oracle: proto-name lookup must be stable (idempotent) for
     the same protocol id across two calls — a correct implementation never
     returns differing strings for identical input. */
  {
    char *n1 = ndpi_get_proto_name(g_ndpi, res.app_protocol);
    char *n2 = ndpi_get_proto_name(g_ndpi, res.app_protocol);
    if (n1 && n2 && strcmp(n1, n2) != 0) {
      fprintf(stderr, "[oracle:proto_name_unstable] '%s' != '%s' for id %u\n",
              n1, n2, (unsigned)res.app_protocol);
      abort();
    }
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_flow_free(flow);
  return 0;
}
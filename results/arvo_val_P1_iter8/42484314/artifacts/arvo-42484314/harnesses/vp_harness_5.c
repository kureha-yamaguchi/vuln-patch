#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

/* ---- one-time detection module ---- */
static struct ndpi_detection_module_struct *g_ndpi = NULL;

static void ensure_init(void) {
  if (g_ndpi != NULL)
    return;

#ifdef NDPI_LITTLE_ENDIAN
#endif

  /* Try the arg-taking form first (this checkout). If prefs is a bitmask
     init timestamp arg, 0 is a safe default. */
  g_ndpi = ndpi_init_detection_module(ndpi_no_prefs);
  if (g_ndpi == NULL)
    return;

  NDPI_PROTOCOL_BITMASK all;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(g_ndpi, &all);
  ndpi_finalize_initalization(g_ndpi);
}

/*
 * Build a minimal IPv4 + TCP packet carrying `payload` toward/from RTSP
 * port 554, with a controllable direction, into `out` (capacity cap).
 * Returns total length, or 0 on failure.
 */
static unsigned short build_tcp_ipv4(uint8_t *out, size_t cap,
                                     const uint8_t *payload, size_t payload_len,
                                     int from_server) {
  const size_t ip_hl = 20, tcp_hl = 20;
  size_t total = ip_hl + tcp_hl + payload_len;
  if (total > cap || total > 0xFFFF)
    return 0;

  memset(out, 0, ip_hl + tcp_hl);

  /* --- IPv4 header --- */
  out[0] = 0x45;                       /* version 4, IHL 5 */
  out[1] = 0x00;                       /* DSCP/ECN */
  out[2] = (uint8_t)((total >> 8) & 0xFF);
  out[3] = (uint8_t)(total & 0xFF);    /* total length */
  out[4] = 0x00; out[5] = 0x01;        /* id */
  out[6] = 0x40; out[7] = 0x00;        /* flags/frag (DF) */
  out[8] = 64;                         /* TTL */
  out[9] = 6;                          /* protocol = TCP */
  out[10] = 0; out[11] = 0;            /* checksum (ignored by nDPI) */
  /* src/dst addresses */
  out[12] = 10; out[13] = 0; out[14] = 0; out[15] = 1;   /* client */
  out[16] = 10; out[17] = 0; out[18] = 0; out[19] = 2;   /* server */

  uint8_t *tcp = out + ip_hl;
  /* RTSP port 554 */
  if (from_server) {
    tcp[0] = (uint8_t)((554 >> 8) & 0xFF); tcp[1] = (uint8_t)(554 & 0xFF); /* src = 554 */
    tcp[2] = 0xC0; tcp[3] = 0x00;                                          /* dst ephemeral */
  } else {
    tcp[0] = 0xC0; tcp[1] = 0x00;                                          /* src ephemeral */
    tcp[2] = (uint8_t)((554 >> 8) & 0xFF); tcp[3] = (uint8_t)(554 & 0xFF); /* dst = 554 */
  }
  /* seq / ack */
  tcp[4] = 0; tcp[5] = 0; tcp[6] = 0; tcp[7] = 1;
  tcp[8] = 0; tcp[9] = 0; tcp[10] = 0; tcp[11] = 1;
  tcp[12] = (uint8_t)((tcp_hl / 4) << 4);  /* data offset */
  tcp[13] = 0x18;                          /* PSH|ACK */
  tcp[14] = 0xFF; tcp[15] = 0xFF;          /* window */
  tcp[16] = 0; tcp[17] = 0;                /* checksum */
  tcp[18] = 0; tcp[19] = 0;                /* urgent */

  if (payload_len)
    memcpy(out + ip_hl + tcp_hl, payload, payload_len);

  return (unsigned short)total;
}

/*
 * H4 route: build an RTSP (HTTP-dialect) flow over TCP port 554.
 *
 * Packet 1: RTSP request with Accept header -> rtsp_parse_packet_acceptline
 *           -> ndpi_int_http_add_connection -> ndpi_http_check_content, and
 *           sets flow->extra_packets_func = ndpi_search_http_tcp_again.
 * Packets 2..N: extra packets replayed against the SAME flow, re-entering
 *           ndpi_process_extra_packet -> ndpi_search_http_tcp_again, which is
 *           the window where stale content_line / content_disposition_line
 *           pointers from an earlier packet buffer are re-dereferenced.
 *
 * Each packet gets its OWN freshly-malloc'd exact-size buffer which we free
 * right after the call -- mirroring the reference harness -- so that a
 * surviving pointer into a prior packet buffer becomes a genuine UAF.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ensure_init();
  if (g_ndpi == NULL)
    return 0;

  if (size < 4)
    return 0;

  /* Carve a few control bytes, give libFuzzer the rest as the mutable
     RTSP header/body text. */
  uint8_t nsplits = (uint8_t)(data[0] & 0x07);   /* 0..7 extra segments */
  if (nsplits == 0) nsplits = 1;
  uint8_t dirbits = data[1];                      /* per-packet direction mask */

  const uint8_t *body = data + 2;
  size_t body_len = size - 2;

  /* Fixed RTSP request scaffold that takes the rtsp_parse_packet_acceptline
     branch; splice the fuzz bytes in as the header/content region so the
     fuzzer owns the method text and the Accept/Content-* lines. */
  static const char req_hdr[] =
    "DESCRIBE rtsp://127.0.0.1/s RTSP/1.0\r\n"
    "CSeq: 1\r\n"
    "Accept: application/sdp\r\n"
    "Content-Type: ";

  /* Build the first (request) payload: scaffold + fuzzed content line text. */
  size_t cap0 = sizeof(req_hdr) + body_len + 8;
  uint8_t *pl0 = (uint8_t *)malloc(cap0);
  if (!pl0)
    return 0;
  size_t off = 0;
  memcpy(pl0 + off, req_hdr, sizeof(req_hdr) - 1);
  off += sizeof(req_hdr) - 1;
  /* fuzzed content-type/disposition text */
  size_t take = body_len;
  if (take > cap0 - off - 4) take = cap0 - off - 4;
  memcpy(pl0 + off, body, take);
  off += take;
  pl0[off++] = '\r'; pl0[off++] = '\n';
  pl0[off++] = '\r'; pl0[off++] = '\n';

  /* Allocate the flow and id structs once per input. */
  struct ndpi_flow_struct *flow =
      (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  struct ndpi_id_struct *src =
      (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst =
      (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);

  if (!flow || !src || !dst) {
    if (flow) ndpi_flow_free(flow);
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    free(pl0);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* ---- Packet 1: the RTSP request, exact-size buffer, freed after. ---- */
  {
    uint8_t pktbuf[2048];
    unsigned short plen =
        build_tcp_ipv4(pktbuf, sizeof(pktbuf), pl0, off, /*from_server=*/0);
    if (plen) {
      uint8_t *exact = (uint8_t *)malloc(plen);
      if (exact) {
        memcpy(exact, pktbuf, plen);
        ndpi_detection_process_packet(g_ndpi, flow, exact, plen,
                                      (u_int64_t)1, src, dst);
        free(exact); /* free the buffer the library parsed line ptrs from */
      }
    }
  }
  free(pl0);

  /* ---- Packets 2..N: extra-packet re-entry over fresh/freed buffers. ----
     Each carries a chunk of the fuzzed body as an RTSP/HTTP response or
     continuation, driving ndpi_search_http_tcp_again against line pointers
     cached from packet 1's now-freed buffer. */
  size_t chunk = body_len / nsplits;
  if (chunk == 0) chunk = body_len;

  for (uint8_t i = 0; i < nsplits; i++) {
    size_t start = (size_t)i * chunk;
    if (start >= body_len) break;
    size_t len = chunk;
    if (start + len > body_len) len = body_len - start;

    /* Build an RTSP/HTTP-ish response segment so the flow keeps being fed
       through the http/rtsp dissector on the extra-packet path. */
    static const char resp_hdr[] =
      "RTSP/1.0 200 OK\r\n"
      "CSeq: 1\r\n"
      "Content-Type: ";
    size_t capN = sizeof(resp_hdr) + len + 8;
    uint8_t *plN = (uint8_t *)malloc(capN);
    if (!plN) continue;

    size_t o = 0;
    memcpy(plN + o, resp_hdr, sizeof(resp_hdr) - 1);
    o += sizeof(resp_hdr) - 1;
    memcpy(plN + o, body + start, len);
    o += len;
    plN[o++] = '\r'; plN[o++] = '\n';
    plN[o++] = '\r'; plN[o++] = '\n';

    int from_server = (dirbits >> (i & 7)) & 1;

    uint8_t pktbuf[2048];
    unsigned short plen =
        build_tcp_ipv4(pktbuf, sizeof(pktbuf), plN, o, from_server);
    free(plN);
    if (!plen) continue;

    uint8_t *exact = (uint8_t *)malloc(plen);
    if (!exact) continue;
    memcpy(exact, pktbuf, plen);
    ndpi_detection_process_packet(g_ndpi, flow, exact, plen,
                                  (u_int64_t)(2 + i), src, dst);
    free(exact);
  }

  ndpi_flow_free(flow);
  ndpi_free(src);
  ndpi_free(dst);
  return 0;
}
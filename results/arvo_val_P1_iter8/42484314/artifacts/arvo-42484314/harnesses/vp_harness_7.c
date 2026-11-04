#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

/* ---- one-time module init ---- */
static struct ndpi_detection_module_struct *g_ndpi = NULL;

static void init_module(void) {
  NDPI_PROTOCOL_BITMASK all;
  g_ndpi = ndpi_init_detection_module(ndpi_no_prefs);
  if(g_ndpi == NULL) return;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(g_ndpi, &all);
  ndpi_finalize_initalization(g_ndpi);
}

/* Build a minimal IPv4 + TCP packet with a payload and hand it to the
   detection engine. Returns the malloc'd buffer (caller frees). */
static uint8_t *build_tcp_ip(const uint8_t *payload, size_t plen,
                             uint16_t sport, uint16_t dport,
                             uint32_t seq, uint16_t *out_len) {
  /* 20 bytes IP + 20 bytes TCP + payload */
  size_t iplen = 20, tcplen = 20;
  size_t total = iplen + tcplen + plen;
  if(total > 0xffff) { plen = 0xffff - iplen - tcplen; total = iplen + tcplen + plen; }
  uint8_t *buf = (uint8_t *)malloc(total);
  if(!buf) return NULL;
  memset(buf, 0, iplen + tcplen);

  /* IPv4 header */
  buf[0] = 0x45;                      /* version 4, IHL 5 */
  buf[1] = 0x00;                      /* tos */
  buf[2] = (uint8_t)((total >> 8) & 0xff);
  buf[3] = (uint8_t)(total & 0xff);  /* total length */
  buf[4] = 0x00; buf[5] = 0x01;      /* id */
  buf[6] = 0x40; buf[7] = 0x00;      /* flags/frag (DF) */
  buf[8] = 0x40;                     /* ttl */
  buf[9] = 0x06;                     /* protocol TCP */
  /* checksum left 0 */
  /* src addr 10.0.0.1 */
  buf[12] = 10; buf[13] = 0; buf[14] = 0; buf[15] = 1;
  /* dst addr 10.0.0.2 */
  buf[16] = 10; buf[17] = 0; buf[18] = 0; buf[19] = 2;

  /* TCP header at offset 20 */
  uint8_t *tcp = buf + iplen;
  tcp[0] = (uint8_t)((sport >> 8) & 0xff);
  tcp[1] = (uint8_t)(sport & 0xff);
  tcp[2] = (uint8_t)((dport >> 8) & 0xff);
  tcp[3] = (uint8_t)(dport & 0xff);
  tcp[4] = (uint8_t)((seq >> 24) & 0xff);
  tcp[5] = (uint8_t)((seq >> 16) & 0xff);
  tcp[6] = (uint8_t)((seq >> 8) & 0xff);
  tcp[7] = (uint8_t)(seq & 0xff);
  /* ack num 0 */
  tcp[12] = 0x50;                    /* data offset 5 (20 bytes), no options */
  tcp[13] = 0x18;                    /* PSH|ACK */
  tcp[14] = 0xff; tcp[15] = 0xff;    /* window */
  /* checksum/urg left 0 */

  if(plen) memcpy(buf + iplen + tcplen, payload, plen);
  *out_len = (uint16_t)total;
  return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if(g_ndpi == NULL) {
    init_module();
    if(g_ndpi == NULL) return 0;
  }
  if(size < 8) return 0;

  /* Carve two control bytes: how to split the fuzz-owned body into segments. */
  uint8_t seg_ctrl = data[0];
  uint8_t flags    = data[1];
  const uint8_t *body = data + 2;
  size_t body_len = size - 2;

  struct ndpi_flow_struct *flow =
    (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if(flow == NULL) return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src =
    (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst =
    (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  if(src == NULL || dst == NULL) {
    if(src) ndpi_free(src);
    if(dst) ndpi_free(dst);
    ndpi_flow_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  uint16_t sport = 54321, dport = 80;
  uint32_t seq = 1;
  uint64_t tick = 1;

  /* --- Packet 1: an HTTP request that sets http_stage and the line pointers,
     establishing the HTTP flow + extra-packet re-entry state. --- */
  {
    static const char req1[] =
      "GET /download/file.exe HTTP/1.1\r\n"
      "Host: example.com\r\n"
      "Content-Type: application/octet-stream\r\n"
      "Content-Disposition: attachment; filename=\"a.exe\"\r\n"
      "\r\n";
    uint16_t pl = 0;
    uint8_t *pkt = build_tcp_ip((const uint8_t *)req1, sizeof(req1) - 1,
                                sport, dport, seq, &pl);
    if(pkt) {
      ndpi_detection_process_packet(g_ndpi, flow, pkt, pl, tick, src, dst);
      free(pkt);
    }
    seq += (uint32_t)(sizeof(req1) - 1);
    tick++;
  }

  /* --- Packet 2: an HTTP response (server->client) that carries a
     Content-Type and binary body bytes. This drives the response branch and
     should set initial_binary_bytes so the extra-packet path later calls
     ndpi_analyze_content_signature over possibly stale buffers. --- */
  {
    /* Prepend a well-formed HTTP response header, then splice in fuzz-owned
       body bytes which become the "binary signature" captured by the flow. */
    char hdr[256];
    int hlen = snprintf(hdr, sizeof(hdr),
      "HTTP/1.1 200 OK\r\n"
      "Content-Type: application/octet-stream\r\n"
      "Content-Disposition: attachment; filename=\"b.exe\"\r\n"
      "Content-Length: %u\r\n"
      "\r\n", (unsigned)(body_len & 0xffff));
    if(hlen < 0) hlen = 0;

    size_t rlen = (size_t)hlen + body_len;
    uint8_t *resp = (uint8_t *)malloc(rlen ? rlen : 1);
    if(resp) {
      memcpy(resp, hdr, (size_t)hlen);
      if(body_len) memcpy(resp + hlen, body, body_len);
      uint16_t pl = 0;
      /* response: swap direction (server port is source) */
      uint8_t *pkt = build_tcp_ip(resp, rlen, dport, sport, seq, &pl);
      if(pkt) {
        ndpi_detection_process_packet(g_ndpi, flow, pkt, pl, tick, dst, src);
        free(pkt);
      }
      free(resp);
    }
    seq += (uint32_t)rlen;
    tick++;
  }

  /* --- Extra packets: feed several further segments so the engine takes the
     ndpi_process_extra_packet -> ndpi_search_http_tcp_again route, which at
     the end calls ndpi_analyze_content_signature when initial_binary_bytes_len
     is set. The fuzzer owns the body bytes and the segment split. --- */
  {
    int nseg = (seg_ctrl & 0x07) + 1;   /* 1..8 extra packets */
    size_t off = 0;
    size_t chunk = body_len ? (body_len / (size_t)nseg) : 0;
    if(chunk == 0) chunk = 1;

    for(int i = 0; i < nseg; i++) {
      const uint8_t *seg = body + off;
      size_t slen = (off < body_len) ? body_len - off : 0;
      if(slen > chunk) slen = chunk;

      /* Alternate direction depending on a fuzz flag bit to exercise both
         request/response extra-packet branches. */
      uint16_t pl = 0;
      uint8_t *pkt;
      if((flags >> (i & 7)) & 1)
        pkt = build_tcp_ip(seg, slen, dport, sport, seq, &pl); /* srv->cli */
      else
        pkt = build_tcp_ip(seg, slen, sport, dport, seq, &pl); /* cli->srv */

      if(pkt) {
        if((flags >> (i & 7)) & 1)
          ndpi_detection_process_packet(g_ndpi, flow, pkt, pl, tick, dst, src);
        else
          ndpi_detection_process_packet(g_ndpi, flow, pkt, pl, tick, src, dst);
        free(pkt);
      }
      seq += (uint32_t)slen;
      off += (slen ? slen : 1);
      tick++;
      if(off >= body_len && slen == 0) break;
    }
  }

  /* --- New route: force final classification via ndpi_detection_giveup,
     which no accepted harness calls. On the fixed build this runs fully. --- */
  {
    u_int8_t guessed = 0;
    (void)ndpi_detection_giveup(g_ndpi, flow, 1, &guessed);
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_flow_free(flow);
  return 0;
}
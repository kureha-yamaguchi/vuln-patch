#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

/* Globals some project units expect to exist (as in the reference harness). */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

static struct ndpi_detection_module_struct *module = NULL;

/* Minimal IPv4 + TCP header builder. Returns total length written. */
static unsigned short build_tcp_packet(uint8_t *buf, unsigned short bufcap,
                                       uint32_t saddr, uint32_t daddr,
                                       uint16_t sport, uint16_t dport,
                                       uint32_t seq,
                                       const uint8_t *payload, unsigned short plen) {
  const unsigned short iphlen = 20;
  const unsigned short tcphlen = 20;
  if ((unsigned)(iphlen + tcphlen + plen) > bufcap)
    plen = (plen > bufcap - (iphlen + tcphlen)) ? 0 : plen;
  unsigned short total = iphlen + tcphlen + plen;

  memset(buf, 0, total);

  /* IPv4 header */
  buf[0] = 0x45;                      /* version 4, ihl 5 */
  buf[1] = 0x00;                      /* tos */
  buf[2] = (total >> 8) & 0xff;       /* total length */
  buf[3] = total & 0xff;
  buf[4] = 0x00; buf[5] = 0x01;       /* id */
  buf[6] = 0x40; buf[7] = 0x00;       /* flags/frag (DF) */
  buf[8] = 64;                        /* ttl */
  buf[9] = 6;                         /* protocol = TCP */
  /* checksum left 0 (ndpi does not verify) */
  memcpy(&buf[12], &saddr, 4);
  memcpy(&buf[16], &daddr, 4);

  /* TCP header */
  uint8_t *t = buf + iphlen;
  t[0] = (sport >> 8) & 0xff; t[1] = sport & 0xff;
  t[2] = (dport >> 8) & 0xff; t[3] = dport & 0xff;
  t[4] = (seq >> 24) & 0xff; t[5] = (seq >> 16) & 0xff;
  t[6] = (seq >> 8) & 0xff;  t[7] = seq & 0xff;
  /* ack number 0 */
  t[12] = (tcphlen / 4) << 4;         /* data offset = 5 */
  t[13] = 0x18;                       /* PSH+ACK */
  t[14] = 0xff; t[15] = 0xff;         /* window */

  if (plen && payload)
    memcpy(buf + iphlen + tcphlen, payload, plen);

  return total;
}

/* Drive one synthetic packet through the detection engine via a copied,
   exact-size buffer that we free right after (matching the reader's lifetime). */
static void process_once(struct ndpi_flow_struct *flow,
                         struct ndpi_id_struct *src, struct ndpi_id_struct *dst,
                         const uint8_t *pkt, unsigned short len,
                         uint64_t tick) {
  uint8_t *copy = (uint8_t *)malloc(len);
  if (!copy) return;
  memcpy(copy, pkt, len);
  ndpi_detection_process_packet(module, flow, copy, len, tick, src, dst);
  /* The reader frees the packet buffer between packets; do the same so a
     persistent line pointer into this buffer becomes a true dangling read. */
  free(copy);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  if (module == NULL) {
    module = ndpi_init_detection_module();
    if (module == NULL)
      return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }

  /* Per-flow state objects owned by us for the duration of this call. */
  struct ndpi_flow_struct *flow =
      (struct ndpi_flow_struct *)ndpi_flow_malloc(sizeof(struct ndpi_flow_struct));
  if (!flow) return 0;
  memset(flow, 0, sizeof(struct ndpi_flow_struct));

  struct ndpi_id_struct *src =
      (struct ndpi_id_struct *)ndpi_malloc(sizeof(struct ndpi_id_struct));
  struct ndpi_id_struct *dst =
      (struct ndpi_id_struct *)ndpi_malloc(sizeof(struct ndpi_id_struct));
  if (!src || !dst) {
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    ndpi_free(flow);
    return 0;
  }
  memset(src, 0, sizeof(struct ndpi_id_struct));
  memset(dst, 0, sizeof(struct ndpi_id_struct));

  /* Consistent 5-tuple across packets so they stay one flow. */
  uint32_t saddr = htonl(0x0a000001);
  uint32_t daddr = htonl(0x0a000002);
  uint16_t sport = 0xc001;
  uint16_t dport = htons(80);

  /* Carve the fuzzer-controlled fields:
     byte[0]      -> content_disposition_line length nibble control
     byte[1]      -> content_type tail byte
     bytes[2..]   -> header-line payload bytes the fuzzer owns */
  uint8_t cd_ctrl = data[0];
  uint8_t ct_ctrl = data[1];
  const uint8_t *tail = data + 2;
  size_t tail_len = size - 2;

  uint8_t pktbuf[2048];
  uint8_t payload[1600];

  /* ------------------------------------------------------------------ *
   * Packet 1: an HTTP REQUEST carrying an (over-long) Content-Disposition
   * header. This sets packet->content_disposition_line.ptr into THIS
   * packet's buffer, which we free immediately after processing.
   * The fuzzer controls the Content-Disposition length so it can exceed
   * 255 (the u_int8_t truncation path) as well as the stale-pointer path.
   * ------------------------------------------------------------------ */
  {
    /* Fuzzer-controlled disposition length: 32..~900 bytes of filename. */
    unsigned cd_len = 32 + (unsigned)cd_ctrl * 3; /* up to ~800 */
    if (cd_len > 1000) cd_len = 1000;

    size_t off = 0;
    const char *req = "GET /download HTTP/1.1\r\nHost: a.b\r\n"
                      "Content-Type: application/octet-stream\r\n"
                      "Content-Disposition: attachment; filename=";
    size_t rl = strlen(req);
    if (rl < sizeof(payload)) {
      memcpy(payload, req, rl);
      off = rl;
    }
    for (unsigned i = 0; i < cd_len && off < sizeof(payload) - 8; i++) {
      /* Mix fuzz bytes into the filename so content varies. */
      uint8_t c = tail_len ? tail[i % tail_len] : 'x';
      if (c == '\r' || c == '\n' || c == '\0') c = 'A';
      payload[off++] = c;
    }
    /* finish the filename with a fuzzer-controlled extension and CRLFs */
    if (off + 6 < sizeof(payload)) {
      payload[off++] = '.';
      payload[off++] = (ct_ctrl & 1) ? 'e' : 'x';
      payload[off++] = 'e';
    }
    if (off + 4 < sizeof(payload)) {
      payload[off++] = '\r'; payload[off++] = '\n';
      payload[off++] = '\r'; payload[off++] = '\n';
    }

    unsigned short tot = build_tcp_packet(pktbuf, sizeof(pktbuf),
                                          saddr, daddr, sport, dport,
                                          1000, payload, (unsigned short)off);
    process_once(flow, src, dst, pktbuf, tot, 1);
  }

  /* ------------------------------------------------------------------ *
   * Packet 2: an HTTP RESPONSE (response-first/HTTP response branch).
   * Starts with "HTTP/1.1 200 " which drives ndpi_check_http_tcp down
   * the response path -> check_content_type_and_change_protocol
   * -> ndpi_int_http_add_connection -> ndpi_http_check_content.
   * It carries Content-Type but deliberately NO Content-Disposition, so
   * the stale content_disposition_line from packet 1 (now freed) is what
   * ndpi_http_check_content reads via strncmp -- H1 sibling route.
   * ------------------------------------------------------------------ */
  {
    size_t off = 0;
    /* Build a Content-Type whose tail is fuzzer-controlled so app[0] can
       land on 'e'/'v'/'x' branches too. */
    char ctbuf[64];
    char tc = (char)('a' + (ct_ctrl % 26));
    snprintf(ctbuf, sizeof(ctbuf),
             "HTTP/1.1 200 OK\r\nContent-Type: application%c-stuff\r\n", tc);
    size_t cl = strlen(ctbuf);
    if (cl < sizeof(payload)) { memcpy(payload, ctbuf, cl); off = cl; }

    /* A fuzzer-owned extra header line, then blank line. */
    const char *extra = "Host: srv\r\n\r\n";
    size_t el = strlen(extra);
    if (off + el < sizeof(payload)) { memcpy(payload + off, extra, el); off += el; }

    unsigned short tot = build_tcp_packet(pktbuf, sizeof(pktbuf),
                                          /* swap direction: server -> client */
                                          daddr, saddr, dport, sport,
                                          2000, payload, (unsigned short)off);
    process_once(flow, src, dst, pktbuf, tot, 2);
  }

  /* ------------------------------------------------------------------ *
   * Packets 3..N: keep re-entering the extra-packet path (up to
   * max_extra_packets_to_check) with more responses carrying Content-Type
   * but no Content-Disposition, each time freeing the buffer, so the stale
   * pointer is re-read along the response branch. Also mix fuzzer bytes in.
   * ------------------------------------------------------------------ */
  for (int k = 0; k < 4; k++) {
    size_t off = 0;
    const char *resp = "HTTP/1.1 206 Partial Content\r\n"
                       "Content-Type: audio/mpeg\r\n"
                       "Host: srv\r\n\r\n";
    size_t rl = strlen(resp);
    if (rl < sizeof(payload)) { memcpy(payload, resp, rl); off = rl; }
    /* vary payload tail from fuzz bytes */
    if (tail_len && off + 4 < sizeof(payload)) {
      payload[off++] = tail[(k) % tail_len];
      payload[off++] = tail[(k + 1) % tail_len];
    }

    unsigned short tot = build_tcp_packet(pktbuf, sizeof(pktbuf),
                                          daddr, saddr, dport, sport,
                                          3000 + k * 100, payload, (unsigned short)off);
    process_once(flow, src, dst, pktbuf, tot, 3 + k);
  }

  /* Wind down detection; exercises ndpi_detection_giveup (region fn). */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(module, flow, enable_protocol_guess, &guessed);
  }

  /* Teardown of per-flow objects (keep the module live across calls). */
  ndpi_free(src);
  ndpi_free(dst);
  ndpi_free(flow);

  return 0;
}
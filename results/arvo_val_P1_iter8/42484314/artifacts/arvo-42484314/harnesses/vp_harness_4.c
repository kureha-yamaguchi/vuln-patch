#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *module = NULL;

/* Build an Ethernet+IPv4+TCP frame carrying `payload` into `out`.
   Returns total length, or 0 on failure. */
static int build_tcp_packet(uint8_t *out, int out_cap,
                            const uint8_t *payload, int payload_len,
                            uint16_t sport, uint16_t dport,
                            uint32_t seq, int from_server) {
  int eth_len = 14;
  int ip_len = 20;
  int tcp_len = 20;
  int total = eth_len + ip_len + tcp_len + payload_len;
  if (total > out_cap) return 0;

  memset(out, 0, eth_len + ip_len + tcp_len);

  /* Ethernet */
  out[12] = 0x08; out[13] = 0x00; /* IPv4 */

  uint8_t *ip = out + eth_len;
  ip[0] = 0x45;               /* version 4, IHL 5 */
  ip[1] = 0x00;
  uint16_t ip_total = ip_len + tcp_len + payload_len;
  ip[2] = (ip_total >> 8) & 0xff;
  ip[3] = ip_total & 0xff;
  ip[8] = 64;                 /* TTL */
  ip[9] = 6;                  /* TCP */
  /* addresses: pick distinct client/server IPs */
  uint32_t saddr = from_server ? htonl(0x0A000002) : htonl(0x0A000001);
  uint32_t daddr = from_server ? htonl(0x0A000001) : htonl(0x0A000002);
  memcpy(ip + 12, &saddr, 4);
  memcpy(ip + 16, &daddr, 4);

  uint8_t *tcp = ip + ip_len;
  uint16_t s = htons(sport), d = htons(dport);
  memcpy(tcp + 0, &s, 2);
  memcpy(tcp + 2, &d, 2);
  uint32_t nseq = htonl(seq);
  memcpy(tcp + 4, &nseq, 4);
  tcp[12] = (5 << 4);         /* data offset 5 words */
  tcp[13] = 0x18;             /* PSH|ACK */
  tcp[14] = 0xff; tcp[15] = 0xff; /* window */

  if (payload_len > 0)
    memcpy(tcp + tcp_len, payload, payload_len);

  return total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8) return 0;

  if (module == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    module = ndpi_init_detection_module();
    if (module == NULL) return 0;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }

  /* Carve a small count byte and use the rest as RTSP header body text. */
  uint8_t nextra = (data[0] % 6);          /* number of extra packets 0..5 */
  const uint8_t *body = data + 1;
  size_t body_len = size - 1;

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src = ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  if (src == NULL || dst == NULL) {
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    ndpi_flow_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* ---- Packet 1: RTSP DESCRIBE request with Accept header ----
     Shape it to take the rtsp/http request branch. Splice fuzzed bytes
     into the header text so the fuzzer owns the method and header content. */
  {
    char rtsp[4096];
    int n = snprintf(rtsp, sizeof(rtsp),
                     "DESCRIBE rtsp://10.0.0.2/stream RTSP/1.0\r\n"
                     "CSeq: 2\r\n"
                     "Accept: application/sdp\r\n");
    /* append fuzzed header text (kept as raw bytes, newline-safe-ish) */
    size_t avail = sizeof(rtsp) - 1 - (size_t)n;
    size_t take = body_len < avail ? body_len : avail;
    if (take > 0) memcpy(rtsp + n, body, take);
    n += (int)take;
    if ((size_t)n + 2 < sizeof(rtsp)) {
      rtsp[n++] = '\r'; rtsp[n++] = '\n';
    }

    uint8_t pkt[8192];
    int plen = build_tcp_packet(pkt, sizeof(pkt),
                                (const uint8_t *)rtsp, n,
                                /*sport*/ 40000, /*dport*/ 554,
                                /*seq*/ 1000, /*from_server*/ 0);
    if (plen > 0) {
      ndpi_detection_process_packet(module, flow, pkt, (unsigned short)plen,
                                    1 /* tick */, src, dst);
    }
  }

  /* ---- Packet 2: RTSP response that may carry a Content-Type /
     Content-Disposition line, shaped from fuzzed bytes. This sets up
     content_line / content_disposition_line pointers into THIS buffer. */
  {
    char resp[4096];
    int n = snprintf(resp, sizeof(resp),
                     "RTSP/1.0 200 OK\r\n"
                     "CSeq: 2\r\n"
                     "Content-Type: application/sdp\r\n"
                     "Content-Disposition: attachment; filename=");
    size_t avail = sizeof(resp) - 1 - (size_t)n;
    size_t take = body_len < avail ? body_len : avail;
    if (take > 0) memcpy(resp + n, body, take);
    n += (int)take;
    if ((size_t)n + 4 < sizeof(resp)) {
      resp[n++] = '\r'; resp[n++] = '\n';
      resp[n++] = '\r'; resp[n++] = '\n';
    }

    uint8_t pkt[8192];
    int plen = build_tcp_packet(pkt, sizeof(pkt),
                                (const uint8_t *)resp, n,
                                /*sport*/ 554, /*dport*/ 40000,
                                /*seq*/ 2000, /*from_server*/ 1);
    if (plen > 0) {
      ndpi_detection_process_packet(module, flow, pkt, (unsigned short)plen,
                                    2 /* tick */, src, dst);
    }
  }

  /* ---- Extra packets: each is a FRESH buffer, so any line pointer still
     held by the flow from an earlier buffer becomes dangling when the
     extra-packet path (ndpi_search_http_tcp_again -> ndpi_check_http_tcp ->
     ndpi_int_http_add_connection -> ndpi_http_check_content) re-dereferences
     it. We deliberately vary the payload so the fuzzer explores. */
  for (int i = 0; i < nextra; i++) {
    uint8_t xbuf[2048];
    int xlen = 0;

    /* Mix some fuzzed bytes into each extra payload, prefixed with an
       RTSP-ish continuation to keep the dissector interested. */
    char xp[1024];
    int n = snprintf(xp, sizeof(xp),
                     "RTSP/1.0 200 OK\r\nCSeq: %d\r\n", i + 3);
    size_t off = (size_t)i * 13;           /* rotate through the body */
    if (off < body_len) {
      size_t rem = body_len - off;
      size_t avail = sizeof(xp) - 1 - (size_t)n;
      size_t take = rem < avail ? rem : avail;
      if (take > 0) memcpy(xp + n, body + off, take);
      n += (int)take;
    }
    if ((size_t)n + 2 < sizeof(xp)) { xp[n++] = '\r'; xp[n++] = '\n'; }

    xlen = build_tcp_packet(xbuf, sizeof(xbuf),
                            (const uint8_t *)xp, n,
                            /*sport*/ (i & 1) ? 554 : 40000,
                            /*dport*/ (i & 1) ? 40000 : 554,
                            /*seq*/ 3000 + (uint32_t)i * 100,
                            /*from_server*/ (i & 1));
    if (xlen > 0) {
      ndpi_detection_process_packet(module, flow, xbuf, (unsigned short)xlen,
                                    (uint64_t)(3 + i), src, dst);
    }
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_flow_free(flow);
  return 0;
}
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>
#include <errno.h>

/* ---- globals the reference TU defines; harmless to keep ---- */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;

static struct ndpi_detection_module_struct *module = NULL;

static void init_once(void) {
  if(module != NULL) return;
  NDPI_PROTOCOL_BITMASK all;
  module = ndpi_init_detection_module(ndpi_no_prefs);
  if(module == NULL) return;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(module, &all);
  ndpi_finalize_initalization(module);
}

/*
 * Build a minimal IPv4 + TCP packet carrying `payload` as the TCP data.
 * Returns malloc'd buffer (caller frees) and sets *out_len.
 * We pass this straight to ndpi_detection_process_packet, which expects
 * the buffer to begin at the IP header (iph = (struct ndpi_iphdr*)packet).
 */
static unsigned char *build_ip_tcp(const char *payload, size_t payload_len,
                                   uint16_t sport, uint16_t dport,
                                   uint16_t *out_len) {
  /* IPv4 header = 20 bytes, TCP header = 20 bytes */
  size_t ip_hdr = 20, tcp_hdr = 20;
  size_t total = ip_hdr + tcp_hdr + payload_len;
  if(total > 0xffff) { payload_len = 0xffff - ip_hdr - tcp_hdr; total = 0xffff; }
  unsigned char *p = (unsigned char *)calloc(1, total);
  if(!p) return NULL;

  /* --- IPv4 header --- */
  p[0] = 0x45;                 /* version 4, IHL 5 */
  p[1] = 0x00;                 /* DSCP/ECN */
  p[2] = (total >> 8) & 0xff;  /* total length */
  p[3] = total & 0xff;
  p[4] = 0x00; p[5] = 0x01;    /* id */
  p[6] = 0x40; p[7] = 0x00;    /* flags: DF */
  p[8] = 0x40;                 /* TTL */
  p[9] = 0x06;                 /* protocol TCP */
  p[10] = 0; p[11] = 0;        /* checksum (ignored) */
  /* src ip 10.0.0.1 */
  p[12] = 10; p[13] = 0; p[14] = 0; p[15] = 1;
  /* dst ip 10.0.0.2 */
  p[16] = 10; p[17] = 0; p[18] = 0; p[19] = 2;

  /* --- TCP header --- */
  unsigned char *t = p + ip_hdr;
  t[0] = (sport >> 8) & 0xff; t[1] = sport & 0xff;
  t[2] = (dport >> 8) & 0xff; t[3] = dport & 0xff;
  t[4] = 0; t[5] = 0; t[6] = 0; t[7] = 1;   /* seq */
  t[8] = 0; t[9] = 0; t[10] = 0; t[11] = 1; /* ack */
  t[12] = (5 << 4);                         /* data offset 5 (20 bytes), no options */
  t[13] = 0x18;                             /* flags PSH|ACK */
  t[14] = 0xff; t[15] = 0xff;               /* window */
  t[16] = 0; t[17] = 0;                     /* checksum */
  t[18] = 0; t[19] = 0;                     /* urgent */

  if(payload_len)
    memcpy(t + tcp_hdr, payload, payload_len);

  *out_len = (uint16_t)total;
  return p;
}

/*
 * Carve a filename extension and some header bytes from the fuzz input so the
 * fuzzer owns the Content-Disposition filename and content-type lines (the
 * fields ndpi_check_http_header stores into flow->packet.*).
 *
 * Layout of first request (HTTP GET) is synthesised; the fuzzer-controlled
 * bytes get spliced into the filename and an optional Content-Type value.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if(module == NULL) return 0;
  if(size < 8) return 0;

  /* Carve controlling fields from the head of the input. */
  size_t ext_len = (size_t)(data[0] & 0x1f);         /* filename-extension length, 0..31 */
  size_t ct_len  = (size_t)(data[1] & 0x3f);         /* content-type value length, 0..63 */
  size_t body_split = 2;

  const uint8_t *rest = data + body_split;
  size_t rest_len = size - body_split;

  if(ext_len > rest_len) ext_len = rest_len;
  const uint8_t *ext = rest;
  rest += ext_len; rest_len -= ext_len;

  if(ct_len > rest_len) ct_len = rest_len;
  const uint8_t *ct = rest;
  rest += ct_len; rest_len -= ct_len;

  /* remaining bytes become the follow-up (extra) packet payload */
  const uint8_t *tail = rest;
  size_t tail_len = rest_len;

  /* ---------- Build first HTTP request packet ---------- */
  /* Fuzzer owns the extension after "filename=a." and the Content-Type value. */
  char *req = (char *)malloc(1024 + ext_len + ct_len);
  if(!req) return 0;
  size_t off = 0;

  off += sprintf(req + off, "GET /download HTTP/1.1\r\n");
  off += sprintf(req + off, "Host: example.com\r\n");

  /* Content-Type: application<fuzz> -> drives ndpi_http_check_content content_line branch */
  off += sprintf(req + off, "Content-Type: application");
  for(size_t i = 0; i < ct_len; i++) {
    unsigned char c = ct[i];
    if(c == '\r' || c == '\n' || c == 0) c = 'x';
    req[off++] = (char)c;
  }
  off += sprintf(req + off, "\r\n");

  /* Content-Disposition: attachment; filename=a.<fuzz-ext> -> content_disposition_line */
  off += sprintf(req + off, "Content-Disposition: attachment; filename=a.");
  for(size_t i = 0; i < ext_len; i++) {
    unsigned char c = ext[i];
    if(c == '\r' || c == '\n' || c == 0) c = 'x';
    req[off++] = (char)c;
  }
  off += sprintf(req + off, "\r\n\r\n");

  /* ---------- Allocate flow + id structs (freed at end) ---------- */
  struct ndpi_flow_struct *flow =
    (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  struct ndpi_id_struct *src =
    (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst =
    (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  if(!flow || !src || !dst) {
    free(req);
    if(flow) ndpi_flow_free(flow);
    if(src) ndpi_free(src);
    if(dst) ndpi_free(dst);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* ---------- Packet 1: the HTTP request ----------
   * Its IP/TCP buffer is freed right after processing, so any pointer the
   * dissector stored into flow->packet that aims into this buffer becomes
   * dangling before the extra-packet replay below. */
  {
    uint16_t plen = 0;
    unsigned char *pkt = build_ip_tcp(req, off, 12345, 80, &plen);
    if(pkt) {
      ndpi_detection_process_packet(module, flow, pkt, plen,
                                    (u_int64_t)1000, src, dst);
      free(pkt); /* free the buffer the stored line pointers aimed into */
    }
  }
  free(req);

  /* ---------- Packets 2..N: extra-packet replay ----------
   * After the first request, ndpi_int_http_add_connection may have armed
   * flow->extra_packets_func = ndpi_search_http_tcp_again. Feeding fresh
   * packets now re-enters ndpi_check_http_tcp -> ndpi_check_http_header ->
   * ndpi_http_check_content, which re-reads the previously-stored
   * content_line / content_disposition_line pointers (H6 root cause). */
  for(int round = 0; round < 6; round++) {
    /* Each follow-up payload is the fuzzer tail (possibly empty / an HTTP
     * response fragment). Fuzzer mutations vary header/body content. */
    size_t use = tail_len;
    char *fp = (char *)malloc(use + 64);
    if(!fp) break;
    size_t foff = 0;
    /* give the fuzzer the whole range: raw tail becomes the segment body */
    if(use) { memcpy(fp, tail, use); foff = use; }
    /* ensure something to parse as a header-ish segment occasionally */
    if(foff == 0) {
      foff += sprintf(fp, "HTTP/1.1 200 OK\r\nContent-Type: video/mp4\r\n\r\n");
    }

    uint16_t plen = 0;
    unsigned char *pkt = build_ip_tcp(fp, foff, 80, 12345, &plen);
    if(pkt) {
      ndpi_detection_process_packet(module, flow, pkt, plen,
                                    (u_int64_t)(2000 + round), src, dst);
      free(pkt);
    }
    free(fp);

    if(!flow->check_extra_packets)
      break; /* detection decided it is done */
  }

  ndpi_flow_free(flow);
  ndpi_free(src);
  ndpi_free(dst);
  return 0;
}
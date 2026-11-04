#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>

/* globals the reader_util expects (mirrors reference harness) */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/* ---- one-time nDPI engine init ---- */
static struct ndpi_detection_module_struct *g_ndpi = NULL;

static void init_once(void) {
  if(g_ndpi != NULL) return;
  g_ndpi = ndpi_init_detection_module(ndpi_no_prefs);
  if(g_ndpi == NULL) return;
  NDPI_PROTOCOL_BITMASK all;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(g_ndpi, &all);
  ndpi_finalize_initalization(g_ndpi);
}

/* Build an IPv4/TCP packet (no ethernet, since we feed iph directly to
   ndpi_detection_process_packet which treats packet start as the IP header). */
static unsigned char *build_ip_tcp(const char *payload, int payload_len,
                                   u_int16_t sport, u_int16_t dport,
                                   u_int32_t seq, unsigned short *out_len) {
  int ihl = 20, thl = 20;
  int total = ihl + thl + payload_len;
  unsigned char *buf = (unsigned char *)calloc(1, total);
  if(!buf) return NULL;

  /* IPv4 header */
  buf[0] = 0x45;                 /* version 4, IHL 5 */
  buf[1] = 0x00;                 /* tos */
  buf[2] = (total >> 8) & 0xff;  /* total length */
  buf[3] = total & 0xff;
  buf[4] = 0x00; buf[5] = 0x01;  /* id */
  buf[6] = 0x40; buf[7] = 0x00;  /* flags/frag (DF) */
  buf[8] = 64;                   /* ttl */
  buf[9] = 6;                    /* protocol = TCP */
  buf[10] = 0; buf[11] = 0;      /* checksum (ignored) */
  /* src ip 10.0.0.1 */
  buf[12] = 10; buf[13] = 0; buf[14] = 0; buf[15] = 1;
  /* dst ip 10.0.0.2 */
  buf[16] = 10; buf[17] = 0; buf[18] = 0; buf[19] = 2;

  /* TCP header */
  unsigned char *t = buf + ihl;
  t[0] = (sport >> 8) & 0xff; t[1] = sport & 0xff;
  t[2] = (dport >> 8) & 0xff; t[3] = dport & 0xff;
  t[4] = (seq >> 24) & 0xff; t[5] = (seq >> 16) & 0xff;
  t[6] = (seq >> 8) & 0xff;  t[7] = seq & 0xff;
  /* ack */
  t[8] = 0; t[9] = 0; t[10] = 0; t[11] = 0;
  t[12] = (thl / 4) << 4;         /* data offset */
  t[13] = 0x18;                   /* PSH|ACK */
  t[14] = 0xff; t[15] = 0xff;     /* window */
  t[16] = 0; t[17] = 0;           /* checksum */
  t[18] = 0; t[19] = 0;           /* urgent */

  if(payload_len > 0)
    memcpy(buf + ihl + thl, payload, payload_len);

  *out_len = (unsigned short)total;
  return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if(g_ndpi == NULL) return 0;

  /* --- carve controlling fields from the fuzz bytes ---
     We let the fuzzer own the header names/values of the first (rich) packet.
     Explicitly do NOT clamp lengths: let it drive Content-Disposition length
     over sizeof("attachment; filename") + ATTACHMENT_LEN. */
  if(size < 4) return 0;

  /* first 2 bytes: how many fuzz bytes go into the Content-Disposition value */
  size_t cd_val_len = (size_t)(((unsigned)data[0] << 8) | data[1]);
  const uint8_t *rest = data + 2;
  size_t rest_len = size - 2;
  if(cd_val_len > rest_len) cd_val_len = rest_len;

  /* Build packet 1: rich HTTP request with many headers including
     Content-Disposition carrying fuzzed bytes.  This causes
     ndpi_parse_packet_line_info to set content_disposition_line and
     several other descriptors pointing into THIS packet's buffer. */
  char p1[4096];
  int o = 0;
  o += snprintf(p1 + o, sizeof(p1) - o,
                "GET /download HTTP/1.1\r\n"
                "Host: example.com\r\n"
                "User-Agent: fuzz/1.0\r\n"
                "Accept: */*\r\n"
                "Authorization: Basic Zm9vOmJhcg==\r\n"
                "Cookie: sid=abcdef\r\n"
                "Origin: http://example.com\r\n"
                "Content-Type: application/octet-stream\r\n"
                "Content-Disposition: attachment; filename=\"");
  /* splice fuzzed value into the Content-Disposition filename */
  for(size_t i = 0; i < cd_val_len && o < (int)sizeof(p1) - 8; i++) {
    unsigned char c = rest[i];
    /* keep it on one header line: avoid CR/LF which would terminate the line */
    if(c == '\r' || c == '\n' || c == '\0') c = 'A';
    p1[o++] = (char)c;
  }
  o += snprintf(p1 + o, sizeof(p1) - o, "\"\r\n\r\n");
  int p1_len = o;

  /* Build packet 2: minimal request on the SAME 5-tuple with NO
     Content-Disposition and NO Content-Type (actually with Content-Type to
     hit the ndpi_http_check_content content path but NO Content-Disposition),
     so the stale content_disposition_line / other descriptors from packet 1
     are re-read against freed memory. */
  const char *p2 =
      "GET /next HTTP/1.1\r\n"
      "Host: example.com\r\n"
      "Content-Type: application/data\r\n"
      "\r\n";
  int p2_len = (int)strlen(p2);

  u_int16_t sport = 49152, dport = 80;

  unsigned short len1 = 0, len2 = 0;
  unsigned char *pkt1 = build_ip_tcp(p1, p1_len, sport, dport, 1000, &len1);
  unsigned char *pkt2 = build_ip_tcp(p2, p2_len, sport, dport, 1000 + p1_len, &len2);
  if(!pkt1 || !pkt2) { free(pkt1); free(pkt2); return 0; }

  /* fresh flow + id structs for this input */
  struct ndpi_flow_struct *flow =
      (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  struct ndpi_id_struct *src =
      (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst =
      (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);

  if(flow && src && dst) {
    memset(flow, 0, SIZEOF_FLOW_STRUCT);
    memset(src, 0, SIZEOF_ID_STRUCT);
    memset(dst, 0, SIZEOF_ID_STRUCT);

    /* Packet 1: own buffer, detection fills descriptors into it. */
    ndpi_detection_process_packet(g_ndpi, flow, pkt1, len1, 1,
                                  src, dst);

    /* Free packet 1 buffer: emulates the reader reusing/freeing the earlier
       packet buffer, so descriptors left dangling point at freed memory. */
    free(pkt1);
    pkt1 = NULL;

    /* Packet 2: same flow, extra-packet path re-enters HTTP dissector which
       re-reads the stale descriptors from freed packet 1 via
       ndpi_parse_packet_line_info / ndpi_http_check_content. */
    ndpi_detection_process_packet(g_ndpi, flow, pkt2, len2, 2,
                                  src, dst);
  }

  if(flow) ndpi_flow_free(flow);
  if(src) ndpi_free(src);
  if(dst) ndpi_free(dst);
  if(pkt1) free(pkt1);
  if(pkt2) free(pkt2);

  return 0;
}
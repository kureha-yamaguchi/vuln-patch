#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Globals required by reader_util.c */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/* ---- little-endian helpers for pcap file format ---- */
static void put16le(uint8_t *p, uint16_t v) { p[0]=v&0xff; p[1]=(v>>8)&0xff; }
static void put32le(uint8_t *p, uint32_t v) {
  p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff;
}
/* big-endian (network) helpers */
static void put16be(uint8_t *p, uint16_t v) { p[0]=(v>>8)&0xff; p[1]=v&0xff; }
static void put32be(uint8_t *p, uint32_t v) {
  p[0]=(v>>24)&0xff; p[1]=(v>>16)&0xff; p[2]=(v>>8)&0xff; p[3]=v&0xff;
}

/*
 * Append one Ethernet/IPv4/TCP packet with the given TCP payload to buffer buf.
 * Uses a fixed 5-tuple so both packets belong to the same flow.
 * seq lets us advance the TCP sequence so the segments are in-order.
 */
static size_t append_tcp_pkt(uint8_t *buf, size_t off,
                             const uint8_t *payload, size_t plen,
                             uint32_t seq, uint16_t sport, uint16_t dport,
                             uint32_t ts_sec) {
  const size_t eth = 14, iph = 20, tcph = 20;
  size_t l4len = tcph + plen;
  size_t l3len = iph + l4len;
  size_t caplen = eth + l3len;

  /* pcap record header (16 bytes, little endian) */
  put32le(buf+off+0, ts_sec);
  put32le(buf+off+4, 0);
  put32le(buf+off+8, (uint32_t)caplen);
  put32le(buf+off+12, (uint32_t)caplen);
  off += 16;

  uint8_t *p = buf + off;

  /* Ethernet header */
  static const uint8_t dmac[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
  static const uint8_t smac[6] = {0x66,0x77,0x88,0x99,0xaa,0xbb};
  memcpy(p+0, dmac, 6);
  memcpy(p+6, smac, 6);
  put16be(p+12, 0x0800); /* IPv4 */

  uint8_t *ip = p + eth;
  ip[0] = 0x45;          /* version 4, IHL 5 */
  ip[1] = 0x00;
  put16be(ip+2, (uint16_t)l3len);
  put16be(ip+4, 0x0001); /* id */
  put16be(ip+6, 0x4000); /* don't fragment */
  ip[8] = 64;            /* ttl */
  ip[9] = 6;             /* TCP */
  put16be(ip+10, 0);     /* checksum (ignored by nDPI) */
  put32be(ip+12, 0x0a000001); /* src 10.0.0.1 */
  put32be(ip+16, 0x0a000002); /* dst 10.0.0.2 */

  uint8_t *tcp = ip + iph;
  put16be(tcp+0, sport);
  put16be(tcp+2, dport);
  put32be(tcp+4, seq);       /* seq */
  put32be(tcp+8, 0);         /* ack */
  tcp[12] = (5 << 4);        /* data offset = 5 (20 bytes), no options */
  tcp[13] = 0x18;            /* PSH+ACK */
  put16be(tcp+14, 0xffff);   /* window */
  put16be(tcp+16, 0);        /* checksum */
  put16be(tcp+18, 0);        /* urgent ptr */

  if (plen) memcpy(tcp + tcph, payload, plen);

  off += caplen;
  return off;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Need some room for the fuzzer to own the header lines. */
  if (size < 8) return 0;

  /* -------- carve controlling fields from the fuzz input -------- */
  /*
   * byte0: length of the Content-Disposition filename tail in packet 1
   *        (lets the fuzzer make the stale line arbitrarily long, incl. the
   *         u_int8_t-truncation territory > 255 would require, but we cap to
   *         what fits so we never corrupt the pcap container itself)
   * byte1: length of the Content-Type value carved for packet 2
   * remaining bytes: raw material spliced into both header regions.
   */
  size_t fn_len = data[0];           /* 0..255 filename tail length */
  size_t ct_len = data[1];           /* 0..255 content-type value length */
  const uint8_t *body = data + 2;
  size_t body_len = size - 2;

  /* -------- build packet 1 payload: HTTP request with Content-Disposition --
   * This sets packet->content_disposition_line.(ptr,len) pointing into THIS
   * (soon to be freed) packet buffer. */
  static const char p1_prefix[] =
    "GET /download HTTP/1.1\r\n"
    "Host: example.com\r\n"
    "Content-Type: application/octet-stream\r\n"
    "Content-Disposition: attachment; filename=";
  static const char crlfcrlf[] = "\r\n\r\n";

  /* cap filename so total payload stays sane */
  if (fn_len > 1024) fn_len = 1024;

  size_t p1_cap = sizeof(p1_prefix) + fn_len + sizeof(crlfcrlf) + 8;
  uint8_t *p1 = (uint8_t *)malloc(p1_cap);
  if (!p1) return 0;
  size_t p1_len = 0;
  memcpy(p1 + p1_len, p1_prefix, sizeof(p1_prefix) - 1);
  p1_len += sizeof(p1_prefix) - 1;
  for (size_t i = 0; i < fn_len; i++) {
    uint8_t c = body_len ? body[i % body_len] : 'A';
    /* avoid CR/LF inside the filename so the line stays one line */
    if (c == '\r' || c == '\n' || c == '\0') c = 'x';
    p1[p1_len++] = c;
  }
  memcpy(p1 + p1_len, crlfcrlf, sizeof(crlfcrlf) - 1);
  p1_len += sizeof(crlfcrlf) - 1;

  /* -------- build packet 2 payload: HTTP RESPONSE, fuzzer owns Content-Type,
   * deliberately NO Content-Disposition line (so the stale ptr from packet 1
   * is what ndpi_http_check_content reads). ----------------------------- */
  static const char p2_prefix[] = "HTTP/1.1 200 OK\r\nContent-Type: ";
  if (ct_len > 1024) ct_len = 1024;

  size_t p2_cap = sizeof(p2_prefix) + ct_len + sizeof(crlfcrlf) + 32;
  uint8_t *p2 = (uint8_t *)malloc(p2_cap);
  if (!p2) { free(p1); return 0; }
  size_t p2_len = 0;
  memcpy(p2 + p2_len, p2_prefix, sizeof(p2_prefix) - 1);
  p2_len += sizeof(p2_prefix) - 1;
  for (size_t i = 0; i < ct_len; i++) {
    uint8_t c = body_len ? body[(fn_len + i) % body_len] : 'a';
    if (c == '\r' || c == '\n' || c == '\0') c = 'y';
    p2[p2_len++] = c;
  }
  memcpy(p2 + p2_len, crlfcrlf, sizeof(crlfcrlf) - 1);
  p2_len += sizeof(crlfcrlf) - 1;

  /* -------- assemble the pcap file in memory -------- */
  const size_t ghdr = 24;
  const size_t per_pkt_overhead = 16 + 14 + 20 + 20;
  size_t total = ghdr + per_pkt_overhead + p1_len + per_pkt_overhead + p2_len;
  uint8_t *pcap = (uint8_t *)malloc(total);
  if (!pcap) { free(p1); free(p2); return 0; }

  /* pcap global header (little endian magic a1b2c3d4) */
  put32le(pcap+0, 0xa1b2c3d4);
  put16le(pcap+4, 2);   /* version major */
  put16le(pcap+6, 4);   /* version minor */
  put32le(pcap+8, 0);   /* thiszone */
  put32le(pcap+12, 0);  /* sigfigs */
  put32le(pcap+16, 65535); /* snaplen */
  put32le(pcap+20, 1);  /* LINKTYPE_ETHERNET */
  size_t off = ghdr;

  off = append_tcp_pkt(pcap, off, p1, p1_len, 1000,     12345, 80, 1);
  off = append_tcp_pkt(pcap, off, p2, p2_len, 1000 + (uint32_t)p1_len,
                       80, 12345, 2); /* response direction swapped ports */

  free(p1);
  free(p2);

  /* -------- feed the synthetic pcap through the real workflow API -------- */
  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) { free(pcap); return 0; }
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
  }

  if (bufferToFile("/tmp/fuzz_h1.pcap", pcap, off) != 0) {
    free(pcap);
    return 0;
  }
  free(pcap);

  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *pkts = pcap_open_offline("/tmp/fuzz_h1.pcap", errbuf);
  if (pkts == NULL) return 0;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) { pcap_close(pkts); return 0; }

  NDPI_PROTOCOL_BITMASK all;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);
  memset(workflow->stats.protocol_counter, 0,
         sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0,
         sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0,
         sizeof(workflow->stats.protocol_flows));
  ndpi_finalize_initalization(workflow->ndpi_struct);

  struct pcap_pkthdr *header;
  const u_char *pkt;
  int r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    /* exact-size copy so OOB reads trip ASan */
    uint8_t *packet_checked = (uint8_t *)malloc(header->caplen);
    if (!packet_checked) break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);

  return 0;
}
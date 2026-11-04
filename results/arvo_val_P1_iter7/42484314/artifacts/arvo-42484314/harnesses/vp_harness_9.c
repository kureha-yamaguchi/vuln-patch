#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "reader_util.h"
#include "ndpi_api.h"
#include <pcap/pcap.h>

/* globals the reader_util.c expects (same as reference harness) */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/* ---- pcap builder (in-memory via tmpfile path, but constructed here) ---- */

static void put16(uint8_t *p, uint16_t v) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
static void put32(uint8_t *p, uint32_t v) {
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff;
  p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}

/* Append a full pcap record (pcaprec header + Ethernet + IPv6 + TCP + payload)
   into buf at *off. Returns 0 on success, -1 if out of room. */
static int append_ipv6_tcp_packet(uint8_t *buf, size_t cap, size_t *off,
                                  const uint8_t *payload, uint16_t payload_len,
                                  uint32_t ts_sec, uint32_t seq, uint8_t dir) {
  /* Ethernet(14) + IPv6(40) + TCP(20) + payload */
  const uint16_t eth_len = 14;
  const uint16_t ip6_len = 40;
  const uint16_t tcp_len = 20;
  uint32_t frame_len = eth_len + ip6_len + tcp_len + payload_len;
  size_t need = 16 /* pcaprec hdr */ + frame_len;

  if (*off + need > cap) return -1;

  uint8_t *p = buf + *off;

  /* pcap record header: ts_sec, ts_usec, incl_len, orig_len (little endian) */
  p[0] = ts_sec & 0xff; p[1] = (ts_sec >> 8) & 0xff;
  p[2] = (ts_sec >> 16) & 0xff; p[3] = (ts_sec >> 24) & 0xff;
  p[4] = 0; p[5] = 0; p[6] = 0; p[7] = 0;
  p[8] = frame_len & 0xff; p[9] = (frame_len >> 8) & 0xff;
  p[10] = (frame_len >> 16) & 0xff; p[11] = (frame_len >> 24) & 0xff;
  p[12] = frame_len & 0xff; p[13] = (frame_len >> 8) & 0xff;
  p[14] = (frame_len >> 16) & 0xff; p[15] = (frame_len >> 24) & 0xff;
  p += 16;

  /* Ethernet header: dst mac, src mac, ethertype 0x86DD (IPv6) */
  memset(p, 0x02, 6);          /* dst mac */
  memset(p + 6, 0x03, 6);      /* src mac */
  put16(p + 12, 0x86DD);
  p += eth_len;

  /* IPv6 header (40 bytes) */
  /* version(4)/traffic class/flow label */
  p[0] = 0x60; p[1] = 0x00; p[2] = 0x00; p[3] = 0x00;
  put16(p + 4, (uint16_t)(tcp_len + payload_len)); /* payload length */
  p[6] = 6;    /* next header = TCP */
  p[7] = 64;   /* hop limit */
  /* src addr fd00::1 / dst fd00::2, swap by direction to keep one flow */
  {
    uint8_t a_src[16] = {0xfd,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    uint8_t a_dst[16] = {0xfd,0,0,0,0,0,0,0,0,0,0,0,0,0,0,2};
    if (dir == 0) {
      memcpy(p + 8, a_src, 16);
      memcpy(p + 24, a_dst, 16);
    } else {
      memcpy(p + 8, a_dst, 16);
      memcpy(p + 24, a_src, 16);
    }
  }
  p += ip6_len;

  /* TCP header (20 bytes) */
  if (dir == 0) { put16(p + 0, 12345); put16(p + 2, 80); }
  else          { put16(p + 0, 80); put16(p + 2, 12345); }
  put32(p + 4, seq);           /* seq */
  put32(p + 8, 1);             /* ack */
  p[12] = 0x50;                /* data offset = 5 (20 bytes), no options */
  p[13] = 0x18;                /* flags: PSH+ACK */
  put16(p + 14, 0xffff);       /* window */
  put16(p + 16, 0);            /* checksum (ignored by ndpi) */
  put16(p + 18, 0);            /* urgent ptr */
  p += tcp_len;

  /* payload */
  if (payload_len) memcpy(p, payload, payload_len);

  *off += need;
  return 0;
}

static void write_pcap_global_header(uint8_t *buf) {
  /* little endian magic a1b2c3d4 */
  buf[0] = 0xd4; buf[1] = 0xc3; buf[2] = 0xb2; buf[3] = 0xa1;
  buf[4] = 0x02; buf[5] = 0x00;   /* version major 2 */
  buf[6] = 0x04; buf[7] = 0x00;   /* version minor 4 */
  buf[8] = 0; buf[9] = 0; buf[10] = 0; buf[11] = 0;   /* thiszone */
  buf[12] = 0; buf[13] = 0; buf[14] = 0; buf[15] = 0; /* sigfigs */
  buf[16] = 0xff; buf[17] = 0xff; buf[18] = 0; buf[19] = 0; /* snaplen */
  buf[20] = 0x01; buf[21] = 0; buf[22] = 0; buf[23] = 0;    /* linktype 1 = Ethernet */
}

/* The fixed first HTTP request carries an over-long Content-Disposition
   header in an EARLIER segment of the flow, so the stale pointer condition
   is primed (root cause). The fuzzer's payload drives the later packets. */
static const char kFirstReq[] =
  "GET /file HTTP/1.1\r\n"
  "Host: fd00.example\r\n"
  "Content-Type: application/octet-stream\r\n"
  "Content-Disposition: attachment; filename=\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.exe\"\r\n"
  "\r\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) return 0;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
  }

  /* Build an in-memory pcap of an IPv6/TCP HTTP flow. */
  size_t cap = 24 /* global hdr */ + 4096 + size * 2 + 1024;
  uint8_t *pcapbuf = malloc(cap);
  if (pcapbuf == NULL) return 0;
  size_t off = 0;

  write_pcap_global_header(pcapbuf);
  off = 24;

  uint32_t seq0 = 1000, seq1 = 2000;

  /* Packet 1 (client->server): priming request with Content-Disposition.
     This is the EARLIER segment whose buffer the reader frees. */
  append_ipv6_tcp_packet(pcapbuf, cap, &off,
                         (const uint8_t *)kFirstReq,
                         (uint16_t)(sizeof(kFirstReq) - 1),
                         1, seq0, 0);
  seq0 += (uint32_t)(sizeof(kFirstReq) - 1);

  /* Packets 2..N: fuzzer-controlled HTTP payloads in the SAME flow,
     re-entering ndpi_search_http_tcp_again on the extra-packet path.
     Carve the remaining bytes into up to 5 segments so we stay within
     max_extra_packets_to_check. The fuzzer owns these HTTP payloads. */
  {
    size_t pos = 0;
    int pkt = 0;
    uint32_t ts = 2;
    while (pos < size && pkt < 6) {
      /* chunk length carved from a leading byte, remainder is payload */
      size_t remain = size - pos;
      size_t chunk;
      if (remain <= 1) {
        chunk = remain;
      } else {
        uint16_t want = (uint16_t)((data[pos] << 4) | 0x0f);
        pos++;
        remain = size - pos;
        chunk = want;
        if (chunk > remain) chunk = remain;
        if (chunk == 0) chunk = remain < 32 ? remain : 32;
      }
      if (chunk == 0) break;

      uint8_t dir = (pkt & 1); /* alternate direction, same flow */
      if (dir == 0) {
        append_ipv6_tcp_packet(pcapbuf, cap, &off,
                               data + pos, (uint16_t)chunk, ts, seq0, 0);
        seq0 += (uint32_t)chunk;
      } else {
        append_ipv6_tcp_packet(pcapbuf, cap, &off,
                               data + pos, (uint16_t)chunk, ts, seq1, 1);
        seq1 += (uint32_t)chunk;
      }
      pos += chunk;
      pkt++;
      ts++;
    }

    /* Ensure at least one follow-up request after detection even for
       tiny inputs, to re-drive the extra-packet path. */
    if (pkt == 0) {
      static const char kSecondReq[] =
        "GET /next HTTP/1.1\r\n"
        "Host: fd00.example\r\n"
        "Content-Type: video/mpeg\r\n"
        "\r\n";
      append_ipv6_tcp_packet(pcapbuf, cap, &off,
                             (const uint8_t *)kSecondReq,
                             (uint16_t)(sizeof(kSecondReq) - 1),
                             ts, seq0, 0);
    }
  }

  /* Persist to a temp pcap and open via libpcap (same mechanism the
     reference target relies on). */
  const char *path = "/tmp/fuzz_h6.pcap";
  {
    FILE *fd = fopen(path, "wb");
    if (fd == NULL) { free(pcapbuf); return 0; }
    if (fwrite(pcapbuf, 1, off, fd) != off) { fclose(fd); free(pcapbuf); return 0; }
    fclose(fd);
  }
  free(pcapbuf);

  pcap_t *pkts = pcap_open_offline(path, errbuf);
  if (pkts == NULL) return 0;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) { pcap_close(pkts); return 0; }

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
    uint8_t *packet_checked = malloc(header->caplen);
    if (packet_checked == NULL) break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);
  return 0;
}
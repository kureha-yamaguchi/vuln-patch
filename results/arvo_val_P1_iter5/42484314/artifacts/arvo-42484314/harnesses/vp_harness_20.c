#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "reader_util.h"
#include "ndpi_api.h"
#include <pcap/pcap.h>

/* globals the reader_util library expects */
struct ndpi_workflow_prefs *prefs = NULL;
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/* ---- little-endian helpers for pcap global/record headers ---- */
static void put32(uint8_t *p, uint32_t v) {
  p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff;
}
static void put16(uint8_t *p, uint16_t v) {
  p[0]=v&0xff; p[1]=(v>>8)&0xff;
}
/* network byte order (big endian) for on-wire protocol fields */
static void be16(uint8_t *p, uint16_t v) { p[0]=(v>>8)&0xff; p[1]=v&0xff; }

/*
 * Build one Ethernet/IPv4/TCP frame into out.
 * payload/payload_len is the TCP payload.
 * src/dst ports and seq are caller controlled so both packets share the 5-tuple.
 * Returns total frame length.
 */
static size_t build_frame(uint8_t *out,
                          uint16_t sport, uint16_t dport,
                          uint32_t seq,
                          const uint8_t *payload, uint16_t payload_len) {
  size_t off = 0;

  /* Ethernet header (14 bytes) */
  static const uint8_t dmac[6] = {0x02,0,0,0,0,1};
  static const uint8_t smac[6] = {0x02,0,0,0,0,2};
  memcpy(out+off, dmac, 6); off += 6;
  memcpy(out+off, smac, 6); off += 6;
  be16(out+off, 0x0800); off += 2; /* IPv4 */

  uint8_t *ip = out + off;
  size_t ip_off = off;
  uint16_t ip_total = 20 + 20 + payload_len;

  ip[0] = 0x45;            /* v4, ihl=5 */
  ip[1] = 0x00;            /* dscp */
  be16(ip+2, ip_total);    /* total length */
  be16(ip+4, 0x0001);      /* id */
  be16(ip+6, 0x4000);      /* flags: DF */
  ip[8] = 64;              /* ttl */
  ip[9] = 6;               /* proto TCP */
  be16(ip+10, 0);          /* checksum (ignored) */
  put32(ip+12, 0x0a000001);/* src 10.0.0.1 (network order via put32? need BE) */
  /* put32 writes little-endian; IP addr must be big-endian on wire. Fix: */
  ip[12]=10; ip[13]=0; ip[14]=0; ip[15]=1;
  ip[16]=10; ip[17]=0; ip[18]=0; ip[19]=2;
  off += 20;

  uint8_t *tcp = out + off;
  be16(tcp+0, sport);
  be16(tcp+2, dport);
  put32(tcp+4, 0); /* seq big-endian */
  tcp[4]=(seq>>24)&0xff; tcp[5]=(seq>>16)&0xff; tcp[6]=(seq>>8)&0xff; tcp[7]=seq&0xff;
  /* ack */
  tcp[8]=0; tcp[9]=0; tcp[10]=0; tcp[11]=0;
  tcp[12] = (5 << 4); /* data offset = 5 (20 bytes), no options */
  tcp[13] = 0x18;     /* PSH|ACK */
  be16(tcp+14, 0xffff); /* window */
  be16(tcp+16, 0);      /* checksum ignored */
  be16(tcp+18, 0);      /* urgent */
  off += 20;

  if (payload_len) {
    memcpy(out + off, payload, payload_len);
    off += payload_len;
  }

  (void)ip_off;
  return off;
}

/* append a pcap record (little-endian header) */
static size_t append_record(uint8_t *buf, size_t pos,
                            uint32_t ts_sec, uint32_t ts_usec,
                            const uint8_t *frame, uint32_t frame_len) {
  put32(buf+pos, ts_sec);    pos += 4;
  put32(buf+pos, ts_usec);   pos += 4;
  put32(buf+pos, frame_len); pos += 4; /* incl_len */
  put32(buf+pos, frame_len); pos += 4; /* orig_len */
  memcpy(buf+pos, frame, frame_len); pos += frame_len;
  return pos;
}

static int write_file(const char *name, const uint8_t *d, size_t s) {
  FILE *f;
  if (remove(name) != 0 && errno != ENOENT) return -1;
  f = fopen(name, "wb");
  if (!f) return -2;
  if (fwrite(d, 1, s, f) != s) { fclose(f); return -3; }
  fclose(f);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Need a few control bytes plus some payload room */
  if (size < 8) return 0;

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) return 0;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
  }

  /* ---- carve controlling fields from the fuzz input ---- */
  /* Give libFuzzer full range over the content-disposition filename length,
     the ports (5-tuple), and the first packet's header body. */
  uint16_t cd_extra = (uint16_t)(data[0]) | ((uint16_t)(data[1]) << 8); /* filename length control */
  uint16_t sport = (uint16_t)(data[2]) | ((uint16_t)(data[3]) << 8);
  uint16_t dport = (uint16_t)(data[4]) | ((uint16_t)(data[5]) << 8);

  const uint8_t *tail = data + 6;
  size_t tail_len = size - 6;

  /*
   * ---- Packet 1 payload: an HTTP request carrying a Content-Disposition
   * header. We DO NOT clamp cd_extra to "safe": the fuzzer owns it, so it
   * can make content_disposition_line.len anything, including large values
   * that later get read on the stale pointer by ndpi_http_check_content.
   */
  /* Base of an HTTP GET request with Content-Type and Content-Disposition. */
  static const char p1_head[] =
    "GET / HTTP/1.1\r\n"
    "Host: x\r\n"
    "Content-Type: application/octet-stream\r\n"
    "Content-Disposition: attachment; filename=";

  /* filename length: bounded by on-wire capacity, but driven by cd_extra */
  size_t want_fname = (size_t)(cd_extra % 4096); /* keep frame constructible */
  /* Build packet 1 payload buffer */
  size_t p1_cap = sizeof(p1_head) + want_fname + 64;
  uint8_t *p1 = (uint8_t *)malloc(p1_cap);
  if (!p1) return 0;
  size_t p1_len = 0;
  memcpy(p1 + p1_len, p1_head, sizeof(p1_head) - 1);
  p1_len += sizeof(p1_head) - 1;

  /* filename body: use fuzz tail bytes, cycling, to vary extension bytes */
  for (size_t i = 0; i < want_fname; i++) {
    uint8_t c = tail_len ? tail[i % tail_len] : (uint8_t)('a' + (i & 7));
    if (c == '\r' || c == '\n' || c == 0) c = 'a';
    p1[p1_len++] = c;
  }
  /* terminate headers */
  memcpy(p1 + p1_len, "\r\n\r\n", 4);
  p1_len += 4;

  if (p1_len > 0xffff - 40) p1_len = 0xffff - 40; /* IPv4 total-length cap */

  /* ---- Packet 2 payload: the fixed Ookla policy-file request (23 bytes) ----
     ndpi_check_http_tcp requires EXACTLY 23 bytes matching this literal
     (the 23rd byte is the '>' ; memcmp length 23 covers "<policy-file-request/>"). */
  static const uint8_t p2[] =
    "<policy-file-request/>"; /* 22 chars + implicit NUL == 23 bytes compared */
  uint16_t p2_len = 23; /* must be exactly 23 so http_stage==0 branch triggers */

  /* ---- assemble two frames onto the SAME 5-tuple (same direction) ---- */
  size_t frame_cap = 14 + 20 + 20 + p1_len + 16;
  uint8_t *f1 = (uint8_t *)malloc(frame_cap);
  uint8_t f2[14 + 20 + 20 + 32];
  if (!f1) { free(p1); return 0; }

  size_t f1_len = build_frame(f1, sport, dport, 1000, p1, (uint16_t)p1_len);
  size_t f2_len = build_frame(f2, sport, dport, 1000 + (uint32_t)p1_len,
                              p2, p2_len);

  free(p1);

  /* ---- build pcap file in memory ---- */
  size_t pcap_cap = 24 + (16 + f1_len) + (16 + f2_len) + 64;
  uint8_t *pcap = (uint8_t *)malloc(pcap_cap);
  if (!pcap) { free(f1); return 0; }

  size_t pos = 0;
  put32(pcap+pos, 0xa1b2c3d4); pos += 4; /* magic */
  put16(pcap+pos, 2); pos += 2;          /* version major */
  put16(pcap+pos, 4); pos += 2;          /* version minor */
  put32(pcap+pos, 0); pos += 4;          /* thiszone */
  put32(pcap+pos, 0); pos += 4;          /* sigfigs */
  put32(pcap+pos, 65535); pos += 4;      /* snaplen */
  put32(pcap+pos, 1); pos += 4;          /* DLT_EN10MB */

  pos = append_record(pcap, pos, 1, 0, f1, (uint32_t)f1_len);
  pos = append_record(pcap, pos, 2, 0, f2, (uint32_t)f2_len);

  free(f1);

  if (write_file("/tmp/fuzz_ookla.pcap", pcap, pos) != 0) {
    free(pcap);
    return 0;
  }
  free(pcap);

  /* ---- run the real reader pipeline (same init/teardown as reference) ---- */
  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *pkts = pcap_open_offline("/tmp/fuzz_ookla.pcap", errbuf);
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
    /* exact-size buffer to surface overflows, like the reference harness */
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
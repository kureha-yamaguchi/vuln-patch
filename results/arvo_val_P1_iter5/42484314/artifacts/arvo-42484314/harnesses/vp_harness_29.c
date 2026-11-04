#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>

/* globals the reader_util expects */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/* ---- pcap builder helpers (in-memory) ---- */

static void put16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
static void put32(uint8_t *p, uint32_t v) {
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff;
  p[2] = (v >> 8) & 0xff;  p[3] = v & 0xff;
}

/* IPv4 checksum */
static uint16_t ip_csum(const uint8_t *d, int len) {
  uint32_t s = 0;
  for (int i = 0; i + 1 < len; i += 2) s += (d[i] << 8) | d[i + 1];
  if (len & 1) s += d[len - 1] << 8;
  while (s >> 16) s = (s & 0xffff) + (s >> 16);
  return (uint16_t)(~s);
}

/*
 * Emit one Ethernet/IPv4/TCP frame carrying `payload` into out at *off.
 * seq controls TCP sequence; dir!=0 means server->client direction.
 * Returns bytes written (frame + 16-byte pcap record header).
 */
static size_t emit_tcp_frame(uint8_t *out, size_t cap, size_t off,
                             const uint8_t *payload, size_t plen,
                             uint32_t seq, int dir, uint32_t tsec) {
  const int eth = 14, iphl = 20, tcphl = 20;
  size_t framelen = eth + iphl + tcphl + plen;
  size_t need = 16 + framelen;
  if (off + need > cap) return 0;

  uint8_t *rec = out + off;
  /* pcap record header: ts_sec, ts_usec, caplen, len (little-endian) */
  rec[0] = tsec & 0xff; rec[1] = (tsec >> 8) & 0xff;
  rec[2] = (tsec >> 16) & 0xff; rec[3] = (tsec >> 24) & 0xff;
  rec[4] = rec[5] = rec[6] = rec[7] = 0;
  uint32_t cl = (uint32_t)framelen;
  rec[8] = cl & 0xff; rec[9] = (cl >> 8) & 0xff;
  rec[10] = (cl >> 16) & 0xff; rec[11] = (cl >> 24) & 0xff;
  rec[12] = cl & 0xff; rec[13] = (cl >> 8) & 0xff;
  rec[14] = (cl >> 16) & 0xff; rec[15] = (cl >> 24) & 0xff;

  uint8_t *f = rec + 16;
  /* Ethernet header */
  static const uint8_t dmac[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
  static const uint8_t smac[6] = {0x66,0x77,0x88,0x99,0xaa,0xbb};
  memcpy(f, dmac, 6); memcpy(f + 6, smac, 6);
  put16(f + 12, 0x0800); /* IPv4 */

  uint8_t *ip = f + eth;
  ip[0] = 0x45;             /* version 4, ihl 5 */
  ip[1] = 0x00;
  put16(ip + 2, (uint16_t)(iphl + tcphl + plen));
  put16(ip + 4, 0x0001);   /* id */
  put16(ip + 6, 0x4000);   /* DF */
  ip[8] = 64;              /* ttl */
  ip[9] = 6;               /* TCP */
  put16(ip + 10, 0);       /* csum placeholder */
  if (!dir) {
    put32(ip + 12, 0x0a000001); /* client 10.0.0.1 */
    put32(ip + 16, 0x0a000002); /* server 10.0.0.2 */
  } else {
    put32(ip + 12, 0x0a000002);
    put32(ip + 16, 0x0a000001);
  }
  put16(ip + 10, ip_csum(ip, iphl));

  uint8_t *tcp = ip + iphl;
  if (!dir) {
    put16(tcp + 0, 0xc000);  /* src port (ephemeral) */
    put16(tcp + 2, 80);      /* dst port 80 */
  } else {
    put16(tcp + 0, 80);
    put16(tcp + 2, 0xc000);
  }
  put32(tcp + 4, seq);       /* seq */
  put32(tcp + 8, 1);         /* ack */
  tcp[12] = (tcphl / 4) << 4; /* data offset */
  tcp[13] = 0x18;            /* PSH|ACK */
  put16(tcp + 14, 0xffff);   /* window */
  put16(tcp + 16, 0);        /* csum (ignored by ndpi) */
  put16(tcp + 18, 0);        /* urgent */

  if (plen) memcpy(tcp + tcphl, payload, plen);

  return need;
}

/* Append a chunk into a growing buffer (bounded). */
static size_t appendb(uint8_t *buf, size_t cap, size_t off,
                      const void *src, size_t n) {
  if (off + n > cap) n = (off < cap) ? (cap - off) : 0;
  if (n) memcpy(buf + off, src, n);
  return off + n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* carve: first bytes control split of fuzz bytes into
     (disposition-value, accept-value). Leave both to the fuzzer. */
  if (size < 2) return 0;

  uint16_t split = data[0] | (data[1] << 8);
  const uint8_t *body = data + 2;
  size_t bodylen = size - 2;

  size_t disp_len = (bodylen == 0) ? 0 : (split % (bodylen + 1));
  const uint8_t *disp_val = body;
  const uint8_t *acc_val = body + disp_len;
  size_t acc_len = bodylen - disp_len;

  /* Clamp field sizes to keep frames sane but still large. */
  if (disp_len > 400) disp_len = 400;
  if (acc_len > 400) acc_len = 400;

  /* ---- build packet 1 payload: HTTP response/request with
     Content-Disposition so the flow caches content_disposition_line ---- */
  static uint8_t p1[1024];
  size_t o1 = 0;
  {
    const char *hdr =
      "GET /file HTTP/1.1\r\n"
      "Host: example.com\r\n"
      "Content-Type: application/octet-stream\r\n"
      "Content-Disposition: attachment; filename=";
    o1 = appendb(p1, sizeof p1, o1, hdr, strlen(hdr));
    o1 = appendb(p1, sizeof p1, o1, disp_val, disp_len);
    const char *tail = "\r\n\r\n";
    o1 = appendb(p1, sizeof p1, o1, tail, strlen(tail));
  }

  /* ---- build packet 2 payload: request with Accept rtsp-tunnelled
     and a Content-Type but NO Content-Disposition ---- */
  static uint8_t p2[1024];
  size_t o2 = 0;
  {
    const char *l1 =
      "GET / HTTP/1.1\r\n"
      "Host: example.com\r\n"
      "Accept: ";
    o2 = appendb(p2, sizeof p2, o2, l1, strlen(l1));
    /* Seed the rtsp-tunnelled token then splice fuzz bytes after it */
    const char *rtsp = "application/x-rtsp-tunnelled";
    o2 = appendb(p2, sizeof p2, o2, rtsp, strlen(rtsp));
    o2 = appendb(p2, sizeof p2, o2, acc_val, acc_len);
    const char *mid =
      "\r\n"
      "Content-Type: application/octet-stream\r\n"
      "\r\n";
    o2 = appendb(p2, sizeof p2, o2, mid, strlen(mid));
  }

  /* ---- assemble pcap in memory, then hand to the reader via temp file
     (the reader uses pcap_open_offline). ---- */
  static uint8_t pcap[4096];
  size_t off = 0;

  /* global header (24 bytes, little-endian, DLT_EN10MB = 1) */
  if (sizeof pcap < 24) return 0;
  put32(pcap + 0, 0); pcap[0]=0xd4; pcap[1]=0xc3; pcap[2]=0xb2; pcap[3]=0xa1;
  pcap[4] = 0x02; pcap[5] = 0x00;  /* major */
  pcap[6] = 0x04; pcap[7] = 0x00;  /* minor */
  memset(pcap + 8, 0, 8);          /* thiszone, sigfigs */
  pcap[16] = 0xff; pcap[17] = 0xff;
  pcap[18] = 0x00; pcap[19] = 0x00; /* snaplen 0xffff */
  pcap[20] = 0x01; pcap[21] = 0x00;
  pcap[22] = 0x00; pcap[23] = 0x00; /* DLT_EN10MB */
  off = 24;

  size_t w;
  /* packet 1: client -> server, seq 1000 */
  w = emit_tcp_frame(pcap, sizeof pcap, off, p1, o1, 1000, 0, 1);
  if (!w) return 0;
  off += w;
  /* packet 2: same 5-tuple direction, later seq, so same flow */
  w = emit_tcp_frame(pcap, sizeof pcap, off, p2, o2, 1000 + (uint32_t)o1, 0, 2);
  if (!w) return 0;
  off += w;
  /* a third extra packet to push flow through the extra-packet machinery */
  {
    const char *p3 =
      "GET /again HTTP/1.1\r\n"
      "Host: example.com\r\n"
      "Content-Type: audio/basic\r\n"
      "\r\n";
    size_t o3 = strlen(p3);
    w = emit_tcp_frame(pcap, sizeof pcap, off, (const uint8_t *)p3, o3,
                       2000 + (uint32_t)o1 + (uint32_t)o2, 0, 3);
    if (w) off += w;
  }

  /* init prefs once */
  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) return 0;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
  }

  /* write to temp file and open via pcap offline reader */
  const char *fname = "/tmp/fuzz_rtsp.pcap";
  FILE *fd = fopen(fname, "wb");
  if (fd == NULL) return 0;
  if (fwrite(pcap, 1, off, fd) != off) { fclose(fd); return 0; }
  fclose(fd);

  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *pkts = pcap_open_offline(fname, errbuf);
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

  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    uint8_t *packet_checked = malloc(header->caplen);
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
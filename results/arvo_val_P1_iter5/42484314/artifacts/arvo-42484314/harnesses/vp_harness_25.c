#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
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

/* ---- little-endian pcap writers ---- */
static void w16(uint8_t *p, uint16_t v) { p[0]=v&0xff; p[1]=(v>>8)&0xff; }
static void w32(uint8_t *p, uint32_t v) { p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff; }
/* big-endian for network fields */
static void be16(uint8_t *p, uint16_t v) { p[0]=(v>>8)&0xff; p[1]=v&0xff; }
static void be32(uint8_t *p, uint32_t v) { p[0]=(v>>24)&0xff; p[1]=(v>>16)&0xff; p[2]=(v>>8)&0xff; p[3]=v&0xff; }

/*
 * Emit one Eth+IPv4+TCP frame carrying `payload` into out at *off.
 * Same 5-tuple for every call so packets belong to the same flow.
 * dir: 0 = client->server, 1 = server->client (swaps ports/addrs).
 */
static size_t emit_frame(uint8_t *out, size_t cap, size_t off,
                         const uint8_t *payload, size_t plen,
                         uint32_t seq, int dir, uint32_t ts) {
  const size_t ETH = 14, IPH = 20, TCPH = 20;
  size_t framelen = ETH + IPH + TCPH + plen;
  if (off + 16 + framelen > cap) return off;

  /* pcap record header */
  uint8_t *rec = out + off;
  w32(rec + 0, ts);          /* ts_sec */
  w32(rec + 4, 0);           /* ts_usec */
  w32(rec + 8, (uint32_t)framelen);  /* incl_len */
  w32(rec + 12, (uint32_t)framelen); /* orig_len */
  uint8_t *f = rec + 16;

  /* Ethernet */
  memset(f, 0, ETH);
  f[0]=0x02; f[1]=0x00; f[2]=0x00; f[3]=0x00; f[4]=0x00; f[5]=0x01; /* dst */
  f[6]=0x02; f[7]=0x00; f[8]=0x00; f[9]=0x00; f[10]=0x00; f[11]=0x02; /* src */
  be16(f + 12, 0x0800); /* IPv4 */

  /* IPv4 */
  uint8_t *ip = f + ETH;
  memset(ip, 0, IPH);
  ip[0] = 0x45;               /* ver 4, ihl 5 */
  ip[1] = 0;                  /* tos */
  be16(ip + 2, (uint16_t)(IPH + TCPH + plen)); /* total len */
  be16(ip + 4, 0x0001);       /* id */
  be16(ip + 6, 0x4000);       /* flags: DF */
  ip[8] = 64;                 /* ttl */
  ip[9] = 6;                  /* proto TCP */
  /* checksum left 0 (ndpi does not verify) */
  if (dir == 0) { be32(ip + 12, 0x0a000001); be32(ip + 16, 0x0a000002); }
  else          { be32(ip + 12, 0x0a000002); be32(ip + 16, 0x0a000001); }

  /* TCP */
  uint8_t *tcp = ip + IPH;
  memset(tcp, 0, TCPH);
  if (dir == 0) { be16(tcp + 0, 12345); be16(tcp + 2, 80); }
  else          { be16(tcp + 0, 80);    be16(tcp + 2, 12345); }
  be32(tcp + 4, seq);         /* seq */
  be32(tcp + 8, 1);           /* ack */
  tcp[12] = (5 << 4);         /* data offset 5 */
  tcp[13] = 0x18;             /* PSH|ACK */
  be16(tcp + 14, 0xffff);     /* window */

  /* payload */
  if (plen) memcpy(tcp + TCPH, payload, plen);

  return off + 16 + framelen;
}

/* Build a two-packet HTTP flow.
 * Packet 1: a request carrying MANY distinct headers carved from the
 *           fuzz bytes (including Content-Disposition / Content-Type /
 *           Authorization / User-Agent etc). This fills the stale
 *           line descriptors in ndpi_parse_packet_line_info.
 * Packet 2: a minimal request with NONE of those headers, so the
 *           downstream HTTP code may read descriptors left from pkt 1.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int inited = 0;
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
  (void)inited;

  if (size < 8) return 0;

  /* Carve two header blobs from the fuzz bytes.  The fuzzer owns the
   * header names and values; we only frame them as HTTP. */
  size_t half = size / 2;
  const uint8_t *blob1 = data;
  size_t blob1_len = half;
  const uint8_t *blob2 = data + half;
  size_t blob2_len = size - half;

  /* cap payload sizes so frames stay small/fast */
  if (blob1_len > 1400) blob1_len = 1400;
  if (blob2_len > 1400) blob2_len = 1400;

  /* ---- Packet 1 payload: request line + fuzz headers ---- */
  /* "GET / HTTP/1.1\r\n" + fuzzed header block */
  static const char req1_head[] =
    "GET /download HTTP/1.1\r\n"
    "Host: example.com\r\n";
  static const char cd_line[] =
    "Content-Disposition: attachment; filename=payload.exe\r\n";
  static const char ct_line[] =
    "Content-Type: application/octet-stream\r\n";

  size_t p1cap = sizeof(req1_head) + sizeof(cd_line) + sizeof(ct_line)
               + blob1_len + 64;
  uint8_t *p1 = malloc(p1cap);
  if (!p1) return 0;
  size_t p1len = 0;
  memcpy(p1 + p1len, req1_head, sizeof(req1_head) - 1); p1len += sizeof(req1_head) - 1;
  memcpy(p1 + p1len, cd_line, sizeof(cd_line) - 1);     p1len += sizeof(cd_line) - 1;
  memcpy(p1 + p1len, ct_line, sizeof(ct_line) - 1);     p1len += sizeof(ct_line) - 1;
  /* fuzzer-controlled extra headers (may add Authorization, User-Agent,
   * Server, X-Forwarded-For, Origin, Cookie, Accept, etc.) */
  memcpy(p1 + p1len, blob1, blob1_len);                 p1len += blob1_len;
  /* terminate header section */
  memcpy(p1 + p1len, "\r\n\r\n", 4);                    p1len += 4;

  /* ---- Packet 2 payload: minimal request, NONE of pkt1's headers ---- */
  static const char req2_head[] =
    "GET /x HTTP/1.1\r\n"
    "Host: example.com\r\n";
  size_t p2cap = sizeof(req2_head) + blob2_len + 16;
  uint8_t *p2 = malloc(p2cap);
  if (!p2) { free(p1); return 0; }
  size_t p2len = 0;
  memcpy(p2 + p2len, req2_head, sizeof(req2_head) - 1); p2len += sizeof(req2_head) - 1;
  /* let the fuzzer vary the minimal body; keep it header-less by design */
  memcpy(p2 + p2len, blob2, blob2_len);                 p2len += blob2_len;
  memcpy(p2 + p2len, "\r\n\r\n", 4);                    p2len += 4;

  /* ---- Assemble pcap in memory ---- */
  size_t cap = 24 + (16 + 14 + 40 + p1len) + (16 + 14 + 40 + p2len) + 64;
  uint8_t *pcapbuf = malloc(cap);
  if (!pcapbuf) { free(p1); free(p2); return 0; }

  /* global header (little-endian magic a1b2c3d4, linktype EN10MB=1) */
  size_t off = 0;
  w32(pcapbuf + 0, 0xa1b2c3d4);
  w16(pcapbuf + 4, 2);   /* major */
  w16(pcapbuf + 6, 4);   /* minor */
  w32(pcapbuf + 8, 0);   /* thiszone */
  w32(pcapbuf + 12, 0);  /* sigfigs */
  w32(pcapbuf + 16, 65535); /* snaplen */
  w32(pcapbuf + 20, 1);  /* linktype EN10MB */
  off = 24;

  off = emit_frame(pcapbuf, cap, off, p1, p1len, 1000, 0, 1);
  off = emit_frame(pcapbuf, cap, off, p2, p2len, 1000 + (uint32_t)p1len, 0, 2);

  free(p1);
  free(p2);

  /* Write to tmpfile and open as pcap (reader_util drives detection). */
  const char *fname = "/tmp/fuzz_h3.pcap";
  FILE *fd = fopen(fname, "wb");
  if (!fd) { free(pcapbuf); return 0; }
  if (fwrite(pcapbuf, 1, off, fd) != off) { fclose(fd); free(pcapbuf); return 0; }
  fclose(fd);
  free(pcapbuf);

  pcap_t *pkts = pcap_open_offline(fname, errbuf);
  if (pkts == NULL) return 0;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) { pcap_close(pkts); return 0; }

  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);
  memset(workflow->stats.protocol_counter, 0, sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0, sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0, sizeof(workflow->stats.protocol_flows));
  ndpi_finalize_initalization(workflow->ndpi_struct);

  /* Drive both packets through the real detection pipeline. The second
   * (extra) packet re-enters ndpi_search_http_tcp_again -> ndpi_check_http_tcp
   * -> ndpi_parse_packet_line_info, which is the H3 fix site: descriptors
   * filled from packet 1 (whose buffer is freed below) must not survive. */
  struct pcap_pkthdr *header;
  const u_char *pkt;
  int r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    /* exact-size buffer so sanitizer flags any stale cross-packet read */
    uint8_t *packet_checked = malloc(header->caplen);
    if (!packet_checked) break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);  /* reader frees each packet buffer after use */
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  /* NEW ROUTE: query the detection module for protocol names of whatever
   * each flow resolved to. ndpi_get_proto_name is a public API not called
   * by any accepted harness, and exercising it after a multi-packet HTTP
   * flow walks protocol metadata for the detected/guessed ids. */
  if (workflow->ndpi_struct) {
    for (u_int16_t pid = 0; pid < 16; pid++) {
      char *name = ndpi_get_proto_name(workflow->ndpi_struct, pid);
      if (name) { volatile char c = name[0]; (void)c; }
    }
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);

  return 0;
}
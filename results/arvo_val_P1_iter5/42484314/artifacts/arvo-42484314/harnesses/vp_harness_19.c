#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* globals required by reader_util.c (same as reference harness) */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

static int bufferToFile(const char *name, const uint8_t *Data, size_t Size) {
  FILE *fd;
  if (remove(name) != 0) {
    if (errno != ENOENT)
      return -1;
  }
  fd = fopen(name, "wb");
  if (fd == NULL)
    return -2;
  if (fwrite(Data, 1, Size, fd) != Size) {
    fclose(fd);
    return -3;
  }
  fclose(fd);
  return 0;
}

/* run one pcap file through the full workflow, exactly like the reference harness */
static void run_pcap_file(const char *path) {
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  pkts = pcap_open_offline(path, errbuf);
  if (pkts == NULL)
    return;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) {
    pcap_close(pkts);
    return;
  }

  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);
  memset(workflow->stats.protocol_counter, 0,
         sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0,
         sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0,
         sizeof(workflow->stats.protocol_flows));
  ndpi_finalize_initalization(workflow->ndpi_struct);

  r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    uint8_t *packet_checked = malloc(header->caplen);
    if (packet_checked == NULL)
      break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);
}

/* --- minimal pcap/eth/ip/tcp builders for the H1 synthetic flow --- */

static size_t put_u32be(uint8_t *b, size_t o, uint32_t v) {
  b[o]=(v>>24)&0xff; b[o+1]=(v>>16)&0xff; b[o+2]=(v>>8)&0xff; b[o+3]=v&0xff; return o+4;
}
static size_t put_u16be(uint8_t *b, size_t o, uint16_t v) {
  b[o]=(v>>8)&0xff; b[o+1]=v&0xff; return o+2;
}
static size_t put_u32le(uint8_t *b, size_t o, uint32_t v) {
  b[o]=v&0xff; b[o+1]=(v>>8)&0xff; b[o+2]=(v>>16)&0xff; b[o+3]=(v>>24)&0xff; return o+4;
}
static size_t put_u16le(uint8_t *b, size_t o, uint16_t v) {
  b[o]=v&0xff; b[o+1]=(v>>8)&0xff; return o+2;
}

/* build Ethernet+IPv4+TCP+payload frame into out, return length */
static size_t build_frame(uint8_t *out,
                          uint32_t saddr, uint32_t daddr,
                          uint16_t sport, uint16_t dport,
                          uint32_t seq,
                          const uint8_t *payload, size_t plen) {
  size_t o = 0;
  /* Ethernet: dst mac, src mac, ethertype 0x0800 */
  static const uint8_t dmac[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
  static const uint8_t smac[6] = {0x66,0x77,0x88,0x99,0xaa,0xbb};
  memcpy(out+o, dmac, 6); o += 6;
  memcpy(out+o, smac, 6); o += 6;
  o = put_u16be(out, o, 0x0800);

  size_t ip_off = o;
  size_t tcp_hlen = 20;
  size_t ip_hlen = 20;
  uint16_t total_ip_len = (uint16_t)(ip_hlen + tcp_hlen + plen);

  out[o++] = 0x45;                 /* version 4, ihl 5 */
  out[o++] = 0x00;                 /* tos */
  o = put_u16be(out, o, total_ip_len);
  o = put_u16be(out, o, 0x0001);   /* id */
  o = put_u16be(out, o, 0x4000);   /* flags DF */
  out[o++] = 64;                   /* ttl */
  out[o++] = 6;                    /* proto tcp */
  o = put_u16be(out, o, 0x0000);   /* checksum (0, ndpi ignores) */
  o = put_u32be(out, o, saddr);
  o = put_u32be(out, o, daddr);

  size_t tcp_off = o;
  o = put_u16be(out, o, sport);
  o = put_u16be(out, o, dport);
  o = put_u32be(out, o, seq);      /* seq */
  o = put_u32be(out, o, 0x00000000); /* ack */
  out[o++] = (uint8_t)((tcp_hlen/4) << 4); /* data offset */
  out[o++] = 0x18;                 /* flags PSH|ACK */
  o = put_u16be(out, o, 0xffff);   /* window */
  o = put_u16be(out, o, 0x0000);   /* checksum */
  o = put_u16be(out, o, 0x0000);   /* urg ptr */

  (void)ip_off; (void)tcp_off;

  if (plen) {
    memcpy(out+o, payload, plen);
    o += plen;
  }
  return o;
}

/* Build a 2-packet synthetic pcap:
 *   pkt1 = client->server HTTP request with Content-Disposition (fuzz-controlled filename)
 *   pkt2 = server->client "HTTP/1.1 200 OK" response with fuzz-controlled Content-Type,
 *          NO Content-Disposition -> drives check_content_type_and_change_protocol (H1).
 * The fuzz bytes own the header text / lengths.
 */
static size_t build_h1_pcap(uint8_t *out, size_t outcap,
                            const uint8_t *data, size_t size) {
  size_t o = 0;

  /* pcap global header, microsecond magic a1b2c3d4 */
  o = put_u32be(out, o, 0xa1b2c3d4); /* actually big-endian magic writes bytes a1 b2 c3 d4 */
  /* The above wrote a1 b2 c3 d4 which pcap reads as its magic. version major/minor */
  o = put_u16le(out, o, 2);
  o = put_u16le(out, o, 4);
  o = put_u32le(out, o, 0);          /* thiszone */
  o = put_u32le(out, o, 0);          /* sigfigs */
  o = put_u32le(out, o, 65535);      /* snaplen */
  o = put_u32le(out, o, 1);          /* DLT_EN10MB */

  /* carve filename bytes (packet1 content-disposition) and content-type bytes
     (packet2) from the fuzz input */
  size_t half = size / 2;
  const uint8_t *fn = data;
  size_t fn_len = half;
  const uint8_t *ct = data + half;
  size_t ct_len = size - half;

  /* clamp to keep frames small/fast */
  if (fn_len > 200) fn_len = 200;
  if (ct_len > 200) ct_len = 200;

  /* sanitize bytes used inside headers: strip CR/LF so they stay single-line,
     keep everything else as-is so the fuzzer controls the content */
  char fnbuf[256], ctbuf[256];
  size_t fj = 0;
  for (size_t i = 0; i < fn_len && fj < sizeof(fnbuf)-1; i++) {
    uint8_t c = fn[i];
    if (c == '\r' || c == '\n' || c == 0) c = 'A';
    fnbuf[fj++] = (char)c;
  }
  fnbuf[fj] = '\0';
  size_t cj = 0;
  for (size_t i = 0; i < ct_len && cj < sizeof(ctbuf)-1; i++) {
    uint8_t c = ct[i];
    if (c == '\r' || c == '\n' || c == 0) c = 'x';
    ctbuf[cj++] = (char)c;
  }
  ctbuf[cj] = '\0';

  /* --- packet 1: client request with Content-Disposition --- */
  char req[1024];
  int rl = snprintf(req, sizeof(req),
    "GET /download HTTP/1.1\r\n"
    "Host: example.com\r\n"
    "Content-Type: application/octet-stream\r\n"
    "Content-Disposition: attachment; filename=%s.exe\r\n"
    "\r\n", fnbuf);
  if (rl < 0) rl = 0;
  if ((size_t)rl > sizeof(req)) rl = sizeof(req);

  /* --- packet 2: server response, Content-Type but no Content-Disposition --- */
  char resp[1024];
  int sl = snprintf(resp, sizeof(resp),
    "HTTP/1.1 200 OK\r\n"
    "Server: test\r\n"
    "Content-Type: application/%s\r\n"
    "\r\n", ctbuf);
  if (sl < 0) sl = 0;
  if ((size_t)sl > sizeof(resp)) sl = sizeof(resp);

  uint32_t cip = 0x0a000001;  /* 10.0.0.1 client */
  uint32_t sip = 0x0a000002;  /* 10.0.0.2 server */
  uint16_t cport = 0xC000;    /* 49152 */
  uint16_t sport = 80;

  uint8_t frame[2048];

  /* record 1 */
  {
    size_t flen = build_frame(frame, cip, sip, cport, sport, 1000,
                              (const uint8_t *)req, (size_t)rl);
    if (o + 16 + flen > outcap) return o;
    o = put_u32le(out, o, 1);        /* ts sec */
    o = put_u32le(out, o, 0);        /* ts usec */
    o = put_u32le(out, o, (uint32_t)flen); /* caplen */
    o = put_u32le(out, o, (uint32_t)flen); /* len */
    memcpy(out+o, frame, flen);
    o += flen;
  }

  /* record 2 : reversed 5-tuple (server->client) */
  {
    size_t flen = build_frame(frame, sip, cip, sport, cport, 2000,
                              (const uint8_t *)resp, (size_t)sl);
    if (o + 16 + flen > outcap) return o;
    o = put_u32le(out, o, 2);        /* ts sec */
    o = put_u32le(out, o, 0);        /* ts usec */
    o = put_u32le(out, o, (uint32_t)flen);
    o = put_u32le(out, o, (uint32_t)flen);
    memcpy(out+o, frame, flen);
    o += flen;
  }

  return o;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL)
      return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /* ---- ANCHOR ----
   * Keep the reference harness's exact byte-to-API mapping for the recorded PoC:
   * write (data,size) verbatim as a pcap and replay it through the full workflow.
   * This preserves the seed that triggers the known crash site. */
  if (bufferToFile("/tmp/fuzz.pcap", data, size) == 0) {
    run_pcap_file("/tmp/fuzz.pcap");
  }

  /* ---- EXPLORE (H1) ----
   * Build a synthetic 2-packet HTTP flow where packet 1 carries a
   * Content-Disposition line and packet 2 is a "HTTP/1.1 200 OK" response with
   * a Content-Type but NO Content-Disposition. The response-branch of
   * ndpi_check_http_tcp (stage 0, "HTTP/1.") routes into
   * check_content_type_and_change_protocol -> ndpi_int_http_add_connection ->
   * ndpi_http_check_content, a DIFFERENT call site than the extra-packet path
   * of the recorded PoC. The fuzzer owns the header text/lengths so it can
   * drive the stale-descriptor read down this route.
   *
   * Requires enough bytes to carve two header fields; small inputs just run
   * the anchor above. */
  if (size >= 16) {
    static uint8_t pbuf[8192];
    size_t plen = build_h1_pcap(pbuf, sizeof(pbuf), data, size);
    if (plen > 24) { /* at least global header + something */
      if (bufferToFile("/tmp/fuzz_h1.pcap", pbuf, plen) == 0) {
        run_pcap_file("/tmp/fuzz_h1.pcap");
      }
    }
  }

  return 0;
}
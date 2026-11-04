#include "reader_util.h"
#include "ndpi_api.h"
#include <pcap/pcap.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>

#include <stddef.h>
#include <stdlib.h>
#include <string.h>

struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/* ---- minimal pcap/ip/tcp builders -------------------------------------- */

static void put_u16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
static void put_u32(uint8_t *p, uint32_t v) {
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff;
  p[2] = (v >> 8) & 0xff;  p[3] = v & 0xff;
}

/* IPv4 + TCP record emitted into buf, returns number of bytes written */
static size_t emit_tcp_packet(uint8_t *buf, size_t cap,
                              uint32_t saddr, uint32_t daddr,
                              uint16_t sport, uint16_t dport,
                              uint32_t seq, uint32_t ack,
                              const uint8_t *payload, size_t payload_len) {
  const size_t ip_hdr = 20, tcp_hdr = 20;
  size_t total = ip_hdr + tcp_hdr + payload_len;
  if (total > 0xffff || total > cap) return 0;

  uint8_t *ip = buf;
  memset(ip, 0, ip_hdr);
  ip[0] = 0x45;               /* version 4, ihl 5 */
  ip[1] = 0x00;               /* tos */
  put_u16(ip + 2, (uint16_t)total);
  put_u16(ip + 4, 0x0001);    /* id */
  put_u16(ip + 6, 0x4000);    /* flags: DF */
  ip[8] = 64;                 /* ttl */
  ip[9] = 6;                  /* proto TCP */
  put_u16(ip + 10, 0);        /* checksum (ignored by dissector) */
  put_u32(ip + 12, saddr);
  put_u32(ip + 16, daddr);

  uint8_t *tcp = buf + ip_hdr;
  memset(tcp, 0, tcp_hdr);
  put_u16(tcp + 0, sport);
  put_u16(tcp + 2, dport);
  put_u32(tcp + 4, seq);
  put_u32(tcp + 8, ack);
  tcp[12] = (5 << 4);         /* data offset = 5 (20 bytes) */
  tcp[13] = 0x18;             /* PSH|ACK */
  put_u16(tcp + 14, 0xffff);  /* window */
  put_u16(tcp + 16, 0);       /* checksum */
  put_u16(tcp + 18, 0);       /* urg ptr */

  if (payload_len)
    memcpy(buf + ip_hdr + tcp_hdr, payload, payload_len);

  return total;
}

/* append a full pcap record (16-byte rec header + link data) */
static size_t emit_pcap_record(uint8_t *out, size_t cap,
                               const uint8_t *linkdata, size_t linklen) {
  if (16 + linklen > cap) return 0;
  put_u32(out + 0, 0);          /* ts_sec */
  put_u32(out + 4, 0);          /* ts_usec */
  put_u32(out + 8, (uint32_t)linklen); /* incl_len */
  put_u32(out + 12, (uint32_t)linklen);/* orig_len */
  memcpy(out + 16, linkdata, linklen);
  return 16 + linklen;
}

static int run_pcap(const uint8_t *pcap, size_t pcap_len) {
  char errbuf[PCAP_ERRBUF_SIZE];
  FILE *fd = fopen("/tmp/fuzz_h3.pcap", "wb");
  if (!fd) return -1;
  if (fwrite(pcap, 1, pcap_len, fd) != pcap_len) { fclose(fd); return -1; }
  fclose(fd);

  pcap_t *pkts = pcap_open_offline("/tmp/fuzz_h3.pcap", errbuf);
  if (pkts == NULL) return 0;

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) { pcap_close(pkts); return 1; }
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  NDPI_PROTOCOL_BITMASK all;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);
  memset(workflow->stats.protocol_counter, 0, sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0, sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0, sizeof(workflow->stats.protocol_flows));
  ndpi_finalize_initalization(workflow->ndpi_struct);

  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    uint8_t *packet_checked = malloc(header->caplen);
    if (packet_checked) {
      memcpy(packet_checked, pkt, header->caplen);
      ndpi_workflow_process_packet(workflow, header, packet_checked);
      free(packet_checked);
    }
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* carve a few controlling bytes; rest is the long Content-Disposition tail */
  if (size < 8) return 0;

  /* H3 controlling fields carved from fuzz bytes -- given to the fuzzer fully */
  uint8_t cd_len_lo   = data[0];   /* low byte of Content-Disposition value len */
  uint8_t cd_len_hi   = data[1];   /* high byte -> drives the u_int8_t truncation path */
  uint8_t ct_sel      = data[2];   /* chooses the Content-Type value flavour */
  uint8_t seq_jitter  = data[3];   /* affects TCP seq continuity between segments */
  const uint8_t *tail = data + 4;
  size_t tail_len = size - 4;

  /* Build the Content-Disposition value with a fuzzer-chosen length.
     Not clamped to a "safe" value: this exercises both the stale-pointer
     path (len > sizeof("attachment; filename")) and the u_int8_t wrap path
     (value length >= 256). */
  size_t cd_val_len = ((size_t)cd_len_hi << 8) | cd_len_lo;
  if (cd_val_len > 4000) cd_val_len = 4000;   /* keep packet within pcap caplen */

  /* ---- Packet 1 payload: GET + Content-Disposition (sets stale pointer) ---- */
  static uint8_t p1[8192];
  size_t o = 0;
  const char *req1 =
    "GET /download HTTP/1.1\r\n"
    "Host: fuzz.example\r\n"
    "Content-Type: text/html\r\n"
    "Content-Disposition: attachment; filename";
  size_t req1_len = strlen(req1);
  if (req1_len + cd_val_len + 32 > sizeof(p1)) return 0;
  memcpy(p1 + o, req1, req1_len); o += req1_len;
  /* fill the Content-Disposition value from fuzz tail (repeat to length) */
  for (size_t i = 0; i < cd_val_len; i++) {
    uint8_t c = tail_len ? tail[i % tail_len] : (uint8_t)('A' + (i & 15));
    if (c == '\r' || c == '\n' || c == 0) c = '.';
    p1[o++] = c;
  }
  memcpy(p1 + o, "\r\n\r\n", 4); o += 4;
  size_t p1_payload_len = o;

  /* ---- Packet 2 payload: GET + Accept: application/x-rtsp-tunnelled,
     a Content-Type but NO Content-Disposition.  This drives the RTSP
     accept-line branch (rtsp_parse_packet_acceptline) which re-enters
     ndpi_int_http_add_connection -> ndpi_http_check_content while
     content_disposition_line still points into freed packet-1 memory. */
  static uint8_t p2[2048];
  size_t q = 0;
  const char *req2a =
    "GET /stream HTTP/1.1\r\n"
    "Host: fuzz.example\r\n"
    "Accept: application/x-rtsp-tunnelled\r\n"
    "Content-Type: ";
  const char *ct_vals[] = {
    "application/sdp",
    "video/mp4",
    "audio/mpeg",
    "application/x-rar",
    "text/plain"
  };
  const char *ctv = ct_vals[ct_sel % (sizeof(ct_vals) / sizeof(ct_vals[0]))];
  size_t r2a = strlen(req2a), ctvl = strlen(ctv);
  if (r2a + ctvl + 8 > sizeof(p2)) return 0;
  memcpy(p2 + q, req2a, r2a); q += r2a;
  memcpy(p2 + q, ctv, ctvl);  q += ctvl;
  memcpy(p2 + q, "\r\n\r\n", 4); q += 4;
  size_t p2_payload_len = q;

  /* ---- assemble pcap: global header + 2 records (same 5-tuple flow) ---- */
  static uint8_t pcap[32768];
  size_t po = 0;

  /* global header, LINKTYPE_RAW (101) so IPv4 is at offset 0 */
  if (24 > sizeof(pcap)) return 0;
  put_u32(pcap + 0, 0xa1b2c3d4);  /* magic */
  put_u16(pcap + 4, 2);           /* major */
  put_u16(pcap + 6, 4);           /* minor */
  put_u32(pcap + 8, 0);           /* thiszone */
  put_u32(pcap + 12, 0);          /* sigfigs */
  put_u32(pcap + 16, 65535);      /* snaplen */
  put_u32(pcap + 20, 101);        /* LINKTYPE_RAW */
  po = 24;

  uint32_t saddr = 0x0a000001, daddr = 0x0a000002;
  uint16_t sport = 12345, dport = 80;
  uint32_t seq1 = 1000;
  uint32_t seq2 = seq1 + (uint32_t)p1_payload_len + seq_jitter; /* keep in-flow */

  uint8_t linkbuf[8192];
  size_t ln;

  ln = emit_tcp_packet(linkbuf, sizeof(linkbuf), saddr, daddr, sport, dport,
                       seq1, 1, p1, p1_payload_len);
  if (ln == 0) return 0;
  size_t rec = emit_pcap_record(pcap + po, sizeof(pcap) - po, linkbuf, ln);
  if (rec == 0) return 0;
  po += rec;

  ln = emit_tcp_packet(linkbuf, sizeof(linkbuf), saddr, daddr, sport, dport,
                       seq2, 1, p2, p2_payload_len);
  if (ln == 0) return 0;
  rec = emit_pcap_record(pcap + po, sizeof(pcap) - po, linkbuf, ln);
  if (rec == 0) return 0;
  po += rec;

  run_pcap(pcap, po);
  return 0;
}
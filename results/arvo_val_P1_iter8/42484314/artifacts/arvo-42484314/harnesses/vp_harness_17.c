#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "reader_util.h"
#include "ndpi_api.h"
#include <pcap/pcap.h>

/* Globals expected by reader_util.c (mirror reference harness) */
struct ndpi_workflow_prefs *prefs = NULL;
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16;
u_int8_t max_num_tcp_dissected_pkts = 80;

/*
 * H2: drive the HTTP *response-first* branch of ndpi_check_http_tcp
 * (payload starts "HTTP/1.") into check_content_type_and_change_protocol ->
 * ndpi_int_http_add_connection -> ndpi_http_check_content, then re-enter
 * through extra packets (ndpi_search_http_tcp_again) so content_line /
 * content_disposition_line pointers parsed from an earlier packet buffer
 * are re-dereferenced after that buffer is freed.
 *
 * We synthesise a tiny PCAP in memory, write it to a file, and feed it to
 * the project's own workflow path (ndpi_workflow_process_packet). The
 * fuzzer owns the HTTP status line and header *values*; we only emit the
 * container (pcap header + Ethernet/IP/TCP) and the fixed HTTP prefixes
 * that make the library take the response branch.
 */

/* little-endian helpers for classic pcap (magic a1b2c3d4) */
static void put_u16le(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void put_u32le(uint8_t *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
static void put_u16be(uint8_t *p, uint16_t v) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
static void put_u32be(uint8_t *p, uint32_t v) {
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}

/* Build an Ethernet + IPv4 + TCP frame carrying `payload`, append it to buf. */
static size_t append_tcp_packet(uint8_t *out, size_t *cap_used,
                                const uint8_t *payload, uint16_t payload_len,
                                uint32_t seq, uint16_t sport, uint16_t dport,
                                uint32_t ts) {
  uint8_t frame[14 + 20 + 20 + 2048];
  size_t off = 0;

  if (payload_len > 2048) payload_len = 2048;

  /* Ethernet header */
  memset(frame, 0, 14);
  frame[12] = 0x08; frame[13] = 0x00; /* IPv4 */
  off = 14;

  /* IPv4 header (20 bytes) */
  uint16_t ip_total = 20 + 20 + payload_len;
  uint8_t *ip = frame + off;
  memset(ip, 0, 20);
  ip[0] = 0x45;                 /* version 4, IHL 5 */
  ip[1] = 0x00;
  put_u16be(&ip[2], ip_total);
  put_u16be(&ip[4], 0x0001);    /* id */
  ip[6] = 0x40; ip[7] = 0x00;   /* flags: DF */
  ip[8] = 0x40;                 /* ttl */
  ip[9] = 0x06;                 /* protocol TCP */
  /* checksum left 0 (not validated by dissector path) */
  put_u32be(&ip[12], 0x0a000001); /* src 10.0.0.1 */
  put_u32be(&ip[16], 0x0a000002); /* dst 10.0.0.2 */
  off += 20;

  /* TCP header (20 bytes) */
  uint8_t *tcp = frame + off;
  memset(tcp, 0, 20);
  put_u16be(&tcp[0], sport);
  put_u16be(&tcp[2], dport);
  put_u32be(&tcp[4], seq);
  put_u32be(&tcp[8], 0x00000001); /* ack */
  tcp[12] = 0x50;                 /* data offset 5 */
  tcp[13] = 0x18;                 /* PSH|ACK */
  put_u16be(&tcp[14], 0xffff);    /* window */
  off += 20;

  /* payload */
  if (payload_len) memcpy(frame + off, payload, payload_len);
  off += payload_len;

  /* pcap record header (16 bytes, little endian) */
  uint8_t rechdr[16];
  put_u32le(&rechdr[0], ts);       /* ts_sec */
  put_u32le(&rechdr[4], 0);        /* ts_usec */
  put_u32le(&rechdr[8], (uint32_t)off);  /* incl_len */
  put_u32le(&rechdr[12], (uint32_t)off); /* orig_len */

  memcpy(out + *cap_used, rechdr, 16);
  *cap_used += 16;
  memcpy(out + *cap_used, frame, off);
  *cap_used += off;

  return off;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int inited = 0;
  char errbuf[PCAP_ERRBUF_SIZE];
  const char *fname = "/tmp/fuzz_h2.pcap";

  if (!inited) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) return 0;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
    inited = 1;
  }

  if (size < 4) return 0;

  /* Carve a "value" region from the fuzz bytes. The fuzzer owns the status
     line tail and header values; we splice its bytes into the HTTP fields
     that control content_line / content_disposition_line. */
  size_t vlen = size;
  if (vlen > 1400) vlen = 1400;

  /* ---- Build packet 1: HTTP response first ---- */
  /* Fixed prefix forces the response branch; fuzz bytes fill the rest so
     the Content-Type / Content-Disposition values vary. */
  uint8_t p1[2048];
  size_t o1 = 0;
  const char *resp_hdr =
      "HTTP/1.1 200 OK\r\n"
      "Server: x\r\n"
      "Content-Type: application/";
  size_t hl = strlen(resp_hdr);
  memcpy(p1, resp_hdr, hl);
  o1 = hl;

  /* splice first half of fuzz bytes into the Content-Type value */
  {
    size_t half = vlen / 2;
    size_t avail = sizeof(p1) - o1 - 256;
    if (half > avail) half = avail;
    for (size_t i = 0; i < half; i++) {
      uint8_t c = data[i];
      /* keep header line sane-ish but let the fuzzer vary it widely */
      if (c == '\r' || c == '\n') c = '.';
      p1[o1++] = c;
    }
  }
  {
    const char *mid =
        "\r\n"
        "Content-Disposition: attachment; filename=";
    size_t ml = strlen(mid);
    memcpy(p1 + o1, mid, ml);
    o1 += ml;
  }
  {
    size_t half = vlen / 2;
    size_t start = half;
    size_t rest = (start < vlen) ? (vlen - start) : 0;
    size_t avail = sizeof(p1) - o1 - 8;
    if (rest > avail) rest = avail;
    for (size_t i = 0; i < rest; i++) {
      uint8_t c = data[start + i];
      if (c == '\r' || c == '\n') c = '.';
      p1[o1++] = c;
    }
  }
  memcpy(p1 + o1, "\r\n\r\n", 4);
  o1 += 4;

  /* ---- Assemble the pcap in memory ---- */
  /* global header (24 bytes) + records */
  static uint8_t pcapbuf[1 << 16];
  size_t used = 0;

  uint8_t gh[24];
  put_u32le(&gh[0], 0xa1b2c3d4); /* magic (classic, LE) */
  put_u16le(&gh[4], 2);          /* version major */
  put_u16le(&gh[6], 4);          /* version minor */
  put_u32le(&gh[8], 0);          /* thiszone */
  put_u32le(&gh[12], 0);         /* sigfigs */
  put_u32le(&gh[16], 65535);     /* snaplen */
  put_u32le(&gh[20], 1);         /* linktype: Ethernet */
  memcpy(pcapbuf, gh, 24);
  used = 24;

  /* packet 1: server -> client HTTP response (sport 80) */
  append_tcp_packet(pcapbuf, &used, p1, (uint16_t)o1, 1000, 80, 40000, 1);

  /* Extra packets to re-enter via ndpi_search_http_tcp_again. These are
     small follow-up segments on the SAME flow; their buffers get freed in
     the workflow loop between packets, while the flow still holds the line
     pointers parsed from packet 1. */
  {
    /* craft a few extra segments whose contents derive from the fuzz bytes */
    for (int k = 0; k < 4; k++) {
      uint8_t ep[256];
      size_t eo = 0;
      const char *cont = "Content-Type: video/";
      size_t cl = strlen(cont);
      memcpy(ep, cont, cl); eo = cl;
      size_t take = (vlen > 64) ? 64 : vlen;
      for (size_t i = 0; i < take && eo < sizeof(ep) - 8; i++) {
        uint8_t c = data[(i + (size_t)k) % vlen];
        if (c == '\r' || c == '\n') c = '.';
        ep[eo++] = c;
      }
      memcpy(ep + eo, "\r\n\r\n", 4);
      eo += 4;
      /* alternate direction: client and server segments */
      if (used + 16 + 14 + 20 + 20 + eo > sizeof(pcapbuf)) break;
      if (k & 1)
        append_tcp_packet(pcapbuf, &used, ep, (uint16_t)eo,
                          2000 + k * 100, 40000, 80, 2 + k);
      else
        append_tcp_packet(pcapbuf, &used, ep, (uint16_t)eo,
                          2000 + k * 100, 80, 40000, 2 + k);
    }
  }

  /* Write pcap to file (classic pcap API path). */
  {
    FILE *fd;
    if (remove(fname) != 0 && errno != ENOENT) return 0;
    fd = fopen(fname, "wb");
    if (fd == NULL) return 0;
    if (fwrite(pcapbuf, 1, used, fd) != used) { fclose(fd); return 0; }
    fclose(fd);
  }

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
    /* exact-size buffer to expose overflows, freed after each packet so the
       extra-packet path re-reads from freed memory if it holds stale ptrs */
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
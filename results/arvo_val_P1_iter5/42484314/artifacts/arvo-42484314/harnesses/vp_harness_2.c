#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "reader_util.h"
#include "ndpi_api.h"
#include <pcap/pcap.h>

/* globals required by reader_util.c link */
struct ndpi_workflow_prefs *prefs = NULL;
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/* --------- small pcap writer into a memory buffer --------- */

struct membuf {
  uint8_t *p;
  size_t len;
  size_t cap;
};

static void mb_init(struct membuf *m) {
  m->cap = 4096;
  m->p = (uint8_t *)malloc(m->cap);
  m->len = 0;
}
static void mb_push(struct membuf *m, const void *d, size_t n) {
  if (m->len + n > m->cap) {
    while (m->len + n > m->cap) m->cap *= 2;
    m->p = (uint8_t *)realloc(m->p, m->cap);
  }
  memcpy(m->p + m->len, d, n);
  m->len += n;
}

/* pcap global header (little-endian, DLT_EN10MB) */
static void mb_pcap_global_header(struct membuf *m) {
  uint8_t gh[24];
  uint32_t magic = 0xa1b2c3d4;
  uint16_t vmaj = 2, vmin = 4;
  int32_t thiszone = 0;
  uint32_t sigfigs = 0;
  uint32_t snaplen = 65535;
  uint32_t network = 1; /* DLT_EN10MB */
  memcpy(gh + 0, &magic, 4);
  memcpy(gh + 4, &vmaj, 2);
  memcpy(gh + 6, &vmin, 2);
  memcpy(gh + 8, &thiszone, 4);
  memcpy(gh + 12, &sigfigs, 4);
  memcpy(gh + 16, &snaplen, 4);
  memcpy(gh + 20, &network, 4);
  mb_push(m, gh, 24);
}

static void mb_pcap_record(struct membuf *m, const uint8_t *pkt, uint32_t len,
                           uint32_t ts_sec) {
  uint8_t rh[16];
  uint32_t ts_usec = 0;
  memcpy(rh + 0, &ts_sec, 4);
  memcpy(rh + 4, &ts_usec, 4);
  memcpy(rh + 8, &len, 4);
  memcpy(rh + 12, &len, 4);
  mb_push(m, rh, 16);
  mb_push(m, pkt, len);
}

/* build one Eth/IPv4/TCP packet carrying given TCP payload.
   seq/direction controlled by caller. Returns malloc'd buffer + len. */
static uint8_t *build_tcp_packet(const uint8_t *payload, uint16_t payload_len,
                                 int client_to_server, uint32_t seq,
                                 uint32_t *out_len) {
  uint16_t eth_len = 14;
  uint16_t ip_len = 20;
  uint16_t tcp_len = 20;
  uint32_t total = eth_len + ip_len + tcp_len + payload_len;
  uint8_t *buf = (uint8_t *)calloc(1, total);
  uint8_t *ip = buf + eth_len;
  uint8_t *tcp = ip + ip_len;
  uint8_t *pl = tcp + tcp_len;

  /* Ethernet: dst, src MAC, ethertype IPv4 */
  static const uint8_t mac_a[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
  static const uint8_t mac_b[6] = {0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb};
  if (client_to_server) {
    memcpy(buf + 0, mac_b, 6);
    memcpy(buf + 6, mac_a, 6);
  } else {
    memcpy(buf + 0, mac_a, 6);
    memcpy(buf + 6, mac_b, 6);
  }
  buf[12] = 0x08;
  buf[13] = 0x00; /* IPv4 */

  /* IPv4 header */
  ip[0] = 0x45; /* version 4, IHL 5 */
  ip[1] = 0x00;
  uint16_t iptot = ip_len + tcp_len + payload_len;
  ip[2] = (iptot >> 8) & 0xff;
  ip[3] = iptot & 0xff;
  ip[4] = 0x00; ip[5] = 0x01; /* id */
  ip[6] = 0x40; ip[7] = 0x00; /* flags: DF */
  ip[8] = 64;   /* ttl */
  ip[9] = 6;    /* TCP */
  ip[10] = 0; ip[11] = 0; /* checksum (ignored by ndpi) */
  /* consistent 5-tuple; direction swaps src/dst */
  uint32_t ipA = 0x0a000001; /* 10.0.0.1 */
  uint32_t ipB = 0x0a000002; /* 10.0.0.2 */
  uint32_t saddr = client_to_server ? ipA : ipB;
  uint32_t daddr = client_to_server ? ipB : ipA;
  ip[12] = (saddr >> 24) & 0xff; ip[13] = (saddr >> 16) & 0xff;
  ip[14] = (saddr >> 8) & 0xff;  ip[15] = saddr & 0xff;
  ip[16] = (daddr >> 24) & 0xff; ip[17] = (daddr >> 16) & 0xff;
  ip[18] = (daddr >> 8) & 0xff;  ip[19] = daddr & 0xff;

  /* TCP header */
  uint16_t sport = client_to_server ? 12345 : 80;
  uint16_t dport = client_to_server ? 80 : 12345;
  tcp[0] = (sport >> 8) & 0xff; tcp[1] = sport & 0xff;
  tcp[2] = (dport >> 8) & 0xff; tcp[3] = dport & 0xff;
  tcp[4] = (seq >> 24) & 0xff; tcp[5] = (seq >> 16) & 0xff;
  tcp[6] = (seq >> 8) & 0xff;  tcp[7] = seq & 0xff;
  tcp[8] = 0; tcp[9] = 0; tcp[10] = 0; tcp[11] = 0; /* ack */
  tcp[12] = 0x50; /* data offset 5 */
  tcp[13] = 0x18; /* PSH, ACK */
  tcp[14] = 0xff; tcp[15] = 0xff; /* window */
  tcp[16] = 0; tcp[17] = 0; /* checksum */
  tcp[18] = 0; tcp[19] = 0; /* urg */

  if (payload_len) memcpy(pl, payload, payload_len);

  *out_len = total;
  return buf;
}

/* build an HTTP request that carries MANY distinct header lines, with the
   names/values partly carved from fuzz bytes. This is packet 1. */
static uint16_t build_rich_http(uint8_t *out, size_t cap,
                                const uint8_t *fz, size_t fzlen) {
  /* We want Content-Disposition long enough to exercise the stale-read path,
     plus Content-Type and many other header descriptors that
     ndpi_parse_packet_line_info fills but ndpi_reset_packet_line_info may not
     clear. */
  size_t n = 0;
  #define APP(s) do { size_t _l = strlen(s); if (n + _l < cap) { memcpy(out+n, s, _l); n += _l; } } while(0)

  APP("GET /download/file HTTP/1.1\r\n");
  APP("Host: example.com\r\n");
  APP("User-Agent: ");
  /* splice fuzz bytes into user-agent value */
  {
    size_t take = fzlen > 24 ? 24 : fzlen;
    for (size_t i = 0; i < take && n + 1 < cap; i++) {
      uint8_t c = fz[i];
      if (c == '\r' || c == '\n' || c == 0) c = 'A';
      out[n++] = c;
    }
  }
  APP("\r\n");
  APP("Accept: text/html, application/xhtml+xml\r\n");
  APP("Authorization: Basic Zm9vOmJhcg==\r\n");
  APP("Cookie: session=deadbeefcafebabe12345\r\n");
  APP("Origin: http://attacker.example\r\n");
  APP("X-Forwarded-For: 203.0.113.7\r\n");
  APP("Server: fuzz-server/1.0\r\n");
  APP("Content-Type: application/octet-stream\r\n");
  /* Content-Disposition long enough: > sizeof("attachment; filename")
     + ATTACHMENT_LEN so the vulnerable branch would index into it. */
  APP("Content-Disposition: attachment; filename=\"payload-very-long-name.exe\"\r\n");
  APP("\r\n");
  #undef APP
  return (uint16_t)n;
}

/* build a MINIMAL http request on the same flow: a Content-Type but NO
   Content-Disposition and none of the other rich headers, so the downstream
   code reads the stale descriptors left over from packet 1. */
static uint16_t build_minimal_http(uint8_t *out, size_t cap) {
  size_t n = 0;
  #define APP(s) do { size_t _l = strlen(s); if (n + _l < cap) { memcpy(out+n, s, _l); n += _l; } } while(0)
  APP("GET /x HTTP/1.1\r\n");
  APP("Host: example.com\r\n");
  APP("Content-Type: application/octet-stream\r\n");
  APP("\r\n");
  #undef APP
  return (uint16_t)n;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if (size < 4) return 0;

  if (prefs == NULL) {
    prefs = (struct ndpi_workflow_prefs *)calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) return 0;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /* --- Build an in-memory pcap with two HTTP packets on the same flow. --- */
  struct membuf mb;
  mb_init(&mb);
  mb_pcap_global_header(&mb);

  /* packet 1: rich headers (client -> server) */
  {
    uint8_t http1[2048];
    uint16_t l1 = build_rich_http(http1, sizeof(http1), data, size);
    uint32_t plen;
    uint8_t *pkt = build_tcp_packet(http1, l1, /*c2s*/1, /*seq*/1000, &plen);
    mb_pcap_record(&mb, pkt, plen, 1);
    free(pkt);
  }

  /* packet 2: minimal request on the SAME 5-tuple/direction. By now the flow
     has been detected as HTTP and check_extra_packets is set, so this re-enters
     the HTTP dissector via the extra-packet path and ndpi_parse_packet_line_info
     runs again — leaving the content_disposition_line (and the other header
     descriptors) from packet 1 un-reset, which is the H3 root cause. */
  {
    uint8_t http2[256];
    uint16_t l2 = build_minimal_http(http2, sizeof(http2));
    uint32_t plen;
    uint8_t *pkt = build_tcp_packet(http2, l2, /*c2s*/1, /*seq*/2000, &plen);
    mb_pcap_record(&mb, pkt, plen, 2);
    free(pkt);
  }

  /* Optionally add a 3rd packet carved from fuzz bytes to vary buffer
     allocation/order so other stale descriptors can be read. */
  if (size > 8) {
    uint16_t extra = (uint16_t)((data[0] << 8) | data[1]);
    size_t avail = size - 4;
    size_t take = extra % (avail + 1);
    if (take > 0) {
      uint8_t *buf = (uint8_t *)malloc(take + 64);
      /* minimal HTTP-looking prefix then fuzz bytes */
      const char *pfx = "GET /";
      size_t pl = strlen(pfx);
      memcpy(buf, pfx, pl);
      memcpy(buf + pl, data + 4, take);
      uint16_t total = (uint16_t)(pl + take);
      /* ensure a line terminator so the parser treats lines */
      if (total + 2 < take + 64) { buf[total] = '\r'; buf[total+1] = '\n'; total += 2; }
      uint32_t plen;
      uint8_t *pkt = build_tcp_packet(buf, total, /*c2s*/1, /*seq*/3000, &plen);
      mb_pcap_record(&mb, pkt, plen, 3);
      free(pkt);
      free(buf);
    }
  }

  /* --- Hand the in-memory pcap to libpcap via a temp file (portable). --- */
  const char *fname = "/tmp/fuzz_h3.pcap";
  {
    FILE *fd = fopen(fname, "wb");
    if (!fd) { free(mb.p); return 0; }
    if (fwrite(mb.p, 1, mb.len, fd) != mb.len) { fclose(fd); free(mb.p); return 0; }
    fclose(fd);
  }
  free(mb.p);

  pcap_t *pkts = pcap_open_offline(fname, errbuf);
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

  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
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
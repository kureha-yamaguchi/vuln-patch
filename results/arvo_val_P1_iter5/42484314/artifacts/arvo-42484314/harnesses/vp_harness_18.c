#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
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

/* --- small in-memory pcap/packet builders --- */

static void put32(uint8_t *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
static void put16be(uint8_t *p, uint16_t v) {
  p[0] = (v >> 8) & 0xff; p[1] = v & 0xff;
}

/* Build an Ethernet+IPv4+TCP packet with the given TCP payload.
 * swap==0: client->server (sport=12345, dport=80); swap==1: server->client reversed.
 * Returns bytes written into out (must be large enough). */
static size_t build_tcp_packet(uint8_t *out, int swap,
                               const uint8_t *payload, size_t plen,
                               uint32_t seq) {
  size_t off = 0;
  uint8_t *eth = out;
  /* Ethernet: dst, src MAC, ethertype 0x0800 */
  memset(eth, 0, 12);
  eth[0] = 0x02; eth[6] = 0x02; eth[6] = 0x02; /* locally administered */
  put16be(eth + 12, 0x0800);
  off = 14;

  uint8_t *ip = out + off;
  size_t ip_hdr_len = 20;
  size_t tcp_hdr_len = 20;
  uint16_t total_len = (uint16_t)(ip_hdr_len + tcp_hdr_len + plen);
  ip[0] = 0x45;             /* version 4, IHL 5 */
  ip[1] = 0x00;
  put16be(ip + 2, total_len);
  put16be(ip + 4, 0x0001);  /* id */
  put16be(ip + 6, 0x4000);  /* flags: DF */
  ip[8] = 64;               /* ttl */
  ip[9] = 6;                /* protocol TCP */
  put16be(ip + 10, 0);      /* checksum (ignored by nDPI) */
  /* addresses */
  uint32_t a = 0x0a000001; /* 10.0.0.1 */
  uint32_t b = 0x0a000002; /* 10.0.0.2 */
  if(!swap) { put32(ip + 12, a); put32(ip + 16, b); }
  else      { put32(ip + 12, b); put32(ip + 16, a); }
  off += ip_hdr_len;

  uint8_t *tcp = out + off;
  uint16_t sport = 12345, dport = 80;
  if(!swap) { put16be(tcp + 0, sport); put16be(tcp + 2, dport); }
  else      { put16be(tcp + 0, dport); put16be(tcp + 2, sport); }
  put32(tcp + 4, seq);      /* seq */
  put32(tcp + 8, 1);        /* ack */
  tcp[12] = (5 << 4);       /* data offset 5 (20 bytes), no options */
  tcp[13] = 0x18;           /* PSH+ACK */
  put16be(tcp + 14, 0xffff);/* window */
  put16be(tcp + 16, 0);     /* checksum */
  put16be(tcp + 18, 0);     /* urgent */
  off += tcp_hdr_len;

  if(plen) {
    memcpy(out + off, payload, plen);
    off += plen;
  }
  return off;
}

/* append a pcap record (16-byte header + data) */
static size_t append_record(uint8_t *out, size_t off, uint32_t ts_sec, uint32_t ts_usec,
                            const uint8_t *data, size_t len) {
  put32(out + off, ts_sec);       off += 4;
  put32(out + off, ts_usec);      off += 4;
  put32(out + off, (uint32_t)len);off += 4; /* incl_len */
  put32(out + off, (uint32_t)len);off += 4; /* orig_len */
  memcpy(out + off, data, len);   off += len;
  return off;
}

int bufferToFile(const char *name, const uint8_t *Data, size_t Size) {
  FILE *fd;
  if(remove(name) != 0) {
    if(errno != ENOENT) return -1;
  }
  fd = fopen(name, "wb");
  if(fd == NULL) return -2;
  if(fwrite(Data, 1, Size, fd) != Size) { fclose(fd); return -3; }
  fclose(fd);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if(size < 2)
    return 0;

  /* Carve a split point: first chunk feeds packet-1 request body's
     Content-Disposition filename tail; remainder shapes packet-2 reply
     Content-Type. Give libFuzzer the whole range. */
  size_t split = ((size_t)data[0] << 8 | data[1]) % (size + 1);
  const uint8_t *p1frag = data + 2;
  size_t p1frag_len = (split <= size - 2) ? split : (size - 2);
  const uint8_t *p2frag = p1frag + p1frag_len;
  size_t p2frag_len = (size - 2) - p1frag_len;

  if(prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if(prefs == NULL) return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /* ---- Build packet 1: client HTTP request with Content-Disposition ---- */
  /* The filename tail comes from the fuzzer. We keep the structural header
     fixed so the request parses and the disposition line is stored. */
  uint8_t req[2048];
  size_t rl = 0;
  const char *req_head =
    "GET /download HTTP/1.1\r\n"
    "Host: x\r\n"
    "Content-Disposition: attachment; filename=";
  size_t hl = strlen(req_head);
  if(hl + p1frag_len + 64 > sizeof(req)) {
    /* clamp fragment so the packet fits */
    size_t maxfrag = sizeof(req) - hl - 64;
    if(p1frag_len > maxfrag) p1frag_len = maxfrag;
  }
  memcpy(req + rl, req_head, hl); rl += hl;
  /* fuzzer-controlled filename bytes; replace CR/LF so the header line stays whole */
  for(size_t i = 0; i < p1frag_len; i++) {
    uint8_t c = p1frag[i];
    if(c == '\r' || c == '\n' || c == 0) c = 'a';
    req[rl++] = c;
  }
  /* ensure a plausible binary extension so the branch is interesting */
  const char *tail1 = ".exe\r\n\r\n";
  memcpy(req + rl, tail1, strlen(tail1)); rl += strlen(tail1);

  /* ---- Build packet 2: server HTTP response, Content-Type, no disposition ---- */
  uint8_t rsp[2048];
  size_t sl = 0;
  const char *rsp_head =
    "HTTP/1.1 200 OK\r\n"
    "Server: x\r\n"
    "Content-Type: application/";
  size_t shl = strlen(rsp_head);
  if(shl + p2frag_len + 16 > sizeof(rsp)) {
    size_t maxfrag = sizeof(rsp) - shl - 16;
    if(p2frag_len > maxfrag) p2frag_len = maxfrag;
  }
  memcpy(rsp + sl, rsp_head, shl); sl += shl;
  if(p2frag_len == 0) {
    const char *dft = "x-msdownload";
    memcpy(rsp + sl, dft, strlen(dft)); sl += strlen(dft);
  } else {
    for(size_t i = 0; i < p2frag_len; i++) {
      uint8_t c = p2frag[i];
      if(c == '\r' || c == '\n' || c == 0) c = 'x';
      rsp[sl++] = c;
    }
  }
  const char *tail2 = "\r\n\r\n";
  memcpy(rsp + sl, tail2, strlen(tail2)); sl += strlen(tail2);

  /* ---- Assemble pcap in memory ---- */
  uint8_t pcap_buf[8192];
  size_t off = 0;

  /* global header: magic a1b2c3d4 (microsecond), ethernet linktype */
  put32(pcap_buf + off, 0xa1b2c3d4); off += 4;
  put16be(pcap_buf + off, 0); pcap_buf[off] = 0x02; pcap_buf[off+1] = 0x00; off += 2; /* version major=2 LE */
  pcap_buf[off] = 0x04; pcap_buf[off+1] = 0x00; off += 2; /* version minor=4 LE */
  put32(pcap_buf + off, 0); off += 4; /* thiszone */
  put32(pcap_buf + off, 0); off += 4; /* sigfigs */
  put32(pcap_buf + off, 65535); off += 4; /* snaplen */
  put32(pcap_buf + off, 1); off += 4; /* linktype DLT_EN10MB */

  /* packet 1: client -> server */
  {
    uint8_t pkt[4096];
    size_t plen = build_tcp_packet(pkt, 0, req, rl, 1000);
    if(off + 16 + plen < sizeof(pcap_buf))
      off = append_record(pcap_buf, off, 1, 0, pkt, plen);
  }
  /* packet 2: server -> client (reply) */
  {
    uint8_t pkt[4096];
    size_t plen = build_tcp_packet(pkt, 1, rsp, sl, 1);
    if(off + 16 + plen < sizeof(pcap_buf))
      off = append_record(pcap_buf, off, 2, 0, pkt, plen);
  }

  if(bufferToFile("/tmp/fuzz_h1.pcap", pcap_buf, off) != 0)
    return 0;

  pcap_t *pkts = pcap_open_offline("/tmp/fuzz_h1.pcap", errbuf);
  if(pkts == NULL)
    return 0;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if(workflow == NULL) { pcap_close(pkts); return 0; }

  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);
  memset(workflow->stats.protocol_counter, 0, sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0, sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0, sizeof(workflow->stats.protocol_flows));
  ndpi_finalize_initalization(workflow->ndpi_struct);

  const u_char *pkt;
  struct pcap_pkthdr *hdr;
  int r = pcap_next_ex(pkts, &hdr, &pkt);
  while(r > 0) {
    /* exact-size buffer so sanitizer catches overflows, as reference does */
    uint8_t *packet_checked = malloc(hdr->caplen);
    if(packet_checked == NULL) break;
    memcpy(packet_checked, pkt, hdr->caplen);
    ndpi_workflow_process_packet(workflow, hdr, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &hdr, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);
  return 0;
}
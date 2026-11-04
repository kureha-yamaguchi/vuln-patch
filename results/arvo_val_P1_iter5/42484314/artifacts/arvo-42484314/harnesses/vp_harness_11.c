#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

/* globals required by reader_util.c */
struct ndpi_workflow_prefs *prefs = NULL;
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/* ---- minimal pcap builder in memory ---- */

/* We write the pcap into a heap buffer, then to /tmp and open offline,
   because pcap_open_offline needs a file; reader_util uses pcap_t. */

struct pcap_file_hdr {
  uint32_t magic;
  uint16_t version_major;
  uint16_t version_minor;
  int32_t  thiszone;
  uint32_t sigfigs;
  uint32_t snaplen;
  uint32_t network;
};

struct pcap_rec_hdr {
  uint32_t ts_sec;
  uint32_t ts_usec;
  uint32_t incl_len;
  uint32_t orig_len;
};

/* append raw bytes */
static size_t ap(uint8_t *buf, size_t off, const void *src, size_t n) {
  memcpy(buf + off, src, n);
  return off + n;
}

/* Build one Ethernet/IPv4/TCP packet carrying `payload`.
   seq is arbitrary; direction swaps src/dst if dir!=0. */
static size_t build_packet(uint8_t *buf, size_t off,
                           const uint8_t *payload, uint16_t payload_len,
                           int dir, uint32_t tssec, uint32_t tsusec) {
  uint8_t pkt[2048];
  size_t p = 0;

  /* Ethernet header (14 bytes) */
  uint8_t eth[14];
  memset(eth, 0, sizeof(eth));
  eth[0]=0x02; eth[1]=0x00; eth[2]=0x00; eth[3]=0x00; eth[4]=0x00; eth[5]=0x01;
  eth[6]=0x02; eth[7]=0x00; eth[8]=0x00; eth[9]=0x00; eth[10]=0x00; eth[11]=0x02;
  eth[12]=0x08; eth[13]=0x00; /* IPv4 */
  memcpy(pkt + p, eth, 14); p += 14;

  /* IPv4 header (20 bytes) */
  uint16_t ip_total = 20 + 20 + payload_len;
  uint8_t ip[20];
  memset(ip, 0, sizeof(ip));
  ip[0] = 0x45;             /* version 4, IHL 5 */
  ip[1] = 0x00;
  ip[2] = (ip_total >> 8) & 0xff;
  ip[3] = ip_total & 0xff;
  ip[4]=0x00; ip[5]=0x01;   /* id */
  ip[6]=0x40; ip[7]=0x00;   /* flags: DF */
  ip[8]=0x40;               /* ttl */
  ip[9]=0x06;               /* protocol TCP */
  ip[10]=0x00; ip[11]=0x00; /* checksum (ignored by ndpi) */
  uint32_t a1 = htonl(0x0a000001); /* 10.0.0.1 */
  uint32_t a2 = htonl(0x0a000002); /* 10.0.0.2 */
  if(!dir) {
    memcpy(ip+12, &a1, 4);
    memcpy(ip+16, &a2, 4);
  } else {
    memcpy(ip+12, &a2, 4);
    memcpy(ip+16, &a1, 4);
  }
  memcpy(pkt + p, ip, 20); p += 20;

  /* TCP header (20 bytes) */
  uint8_t tcp[20];
  memset(tcp, 0, sizeof(tcp));
  uint16_t sport = dir ? 80 : 12345;
  uint16_t dport = dir ? 12345 : 80;
  tcp[0] = (sport >> 8) & 0xff; tcp[1] = sport & 0xff;
  tcp[2] = (dport >> 8) & 0xff; tcp[3] = dport & 0xff;
  /* seq */
  tcp[4]=0x00; tcp[5]=0x00; tcp[6]=0x00; tcp[7]=0x01;
  /* ack */
  tcp[8]=0x00; tcp[9]=0x00; tcp[10]=0x00; tcp[11]=0x00;
  tcp[12] = 0x50;           /* data offset 5 */
  tcp[13] = 0x18;           /* PSH+ACK */
  tcp[14]=0xff; tcp[15]=0xff; /* window */
  tcp[16]=0x00; tcp[17]=0x00; /* checksum */
  tcp[18]=0x00; tcp[19]=0x00; /* urgent */
  memcpy(pkt + p, tcp, 20); p += 20;

  /* payload */
  if(payload_len) { memcpy(pkt + p, payload, payload_len); p += payload_len; }

  /* record header */
  struct pcap_rec_hdr rh;
  rh.ts_sec = tssec;
  rh.ts_usec = tsusec;
  rh.incl_len = (uint32_t)p;
  rh.orig_len = (uint32_t)p;
  off = ap(buf, off, &rh, sizeof(rh));
  off = ap(buf, off, pkt, p);
  return off;
}

static int bufferToFile(const char *name, const uint8_t *d, size_t n) {
  FILE *fd;
  if(remove(name) != 0 && errno != ENOENT) return -1;
  fd = fopen(name, "wb");
  if(!fd) return -2;
  if(fwrite(d, 1, n, fd) != n) { fclose(fd); return -3; }
  fclose(fd);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if(size < 8) return 0;

  if(prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if(prefs == NULL) return 1;
    prefs->decode_tunnels = 0;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
  }

  /* ---- carve fuzzer-controlled fields ----
     The Content-Type value in the EXTRA (third) packet is controlled by
     the fuzzer, starting after "application/x". We give libFuzzer the whole
     tail range for the mime value so it can drive ndpi_strncasestr over
     content_line.ptr[app_len .. len] which, in the extra-packet path, points
     into a freed earlier buffer. */
  const uint8_t *ctval = data;
  size_t ctval_len = size;
  if(ctval_len > 200) ctval_len = 200; /* keep packet small/fast */

  /* ---- Build packets ----
     Packet 1 (client->server): HTTP GET request with a Host and a
       Content-Disposition line (sets content_disposition_line descriptor).
     Packet 2 (server->client): HTTP/1.x response => triggers detection and
       installs extra_packets_func (ndpi_search_http_tcp_again).
     Packet 3 (client->server, extra packet): HTTP request carrying a
       Content-Type: application/x<fuzz> line but NO Content-Disposition.
       In ndpi_http_check_content this hits the content_line 'x' switch
       branch and runs ndpi_strncasestr over possibly stale content_line. */

  /* Packet 1 payload: GET request with Content-Disposition long enough to
     survive and be referenced later. */
  const char *req1 =
    "GET /download HTTP/1.1\r\n"
    "Host: victim.example.com\r\n"
    "User-Agent: fuzz\r\n"
    "Content-Type: application/octet-stream\r\n"
    "Content-Disposition: attachment; filename=thefile.exe_extra_padding_here\r\n"
    "\r\n";

  /* Packet 2 payload: HTTP response. */
  const char *resp2 =
    "HTTP/1.1 200 OK\r\n"
    "Server: fuzzsrv\r\n"
    "Content-Type: text/html\r\n"
    "Content-Length: 0\r\n"
    "\r\n";

  /* Packet 3 payload: extra request. Content-Type value fuzzer controlled.
     Prefix "application/x" forces app[0]=='x' => binary_file_mimes_x table
     path through ndpi_strncasestr. */
  uint8_t req3[512];
  int n3 = snprintf((char*)req3, sizeof(req3),
                    "GET /again HTTP/1.1\r\n"
                    "Host: victim.example.com\r\n"
                    "Content-Type: application/x");
  if(n3 < 0) return 0;
  size_t room = sizeof(req3) - (size_t)n3 - 8;
  size_t use = ctval_len < room ? ctval_len : room;
  /* splice fuzz bytes as the mime value; strip CR/LF so the header line keeps
     its structure and the value length stays large (len>app_len path) */
  for(size_t i = 0; i < use; i++) {
    uint8_t c = ctval[i];
    if(c == '\r' || c == '\n' || c == '\0') c = 'A';
    req3[n3++] = c;
  }
  req3[n3++] = '\r'; req3[n3++] = '\n';
  req3[n3++] = '\r'; req3[n3++] = '\n';
  req3[n3] = '\0';

  /* Assemble pcap */
  size_t cap = 65536;
  uint8_t *pcapbuf = malloc(cap);
  if(!pcapbuf) return 0;
  size_t off = 0;

  struct pcap_file_hdr fh;
  fh.magic = 0xa1b2c3d4;
  fh.version_major = 2;
  fh.version_minor = 4;
  fh.thiszone = 0;
  fh.sigfigs = 0;
  fh.snaplen = 65535;
  fh.network = 1; /* DLT_EN10MB (Ethernet) */
  off = ap(pcapbuf, off, &fh, sizeof(fh));

  off = build_packet(pcapbuf, off, (const uint8_t*)req1, (uint16_t)strlen(req1), 0, 1, 0);
  off = build_packet(pcapbuf, off, (const uint8_t*)resp2, (uint16_t)strlen(resp2), 1, 2, 0);
  off = build_packet(pcapbuf, off, req3, (uint16_t)n3, 0, 3, 0);
  /* a couple more extra packets on same flow to exercise the extra-packet
     counter / direction flips while content_line may be stale */
  off = build_packet(pcapbuf, off, req3, (uint16_t)n3, 1, 4, 0);
  off = build_packet(pcapbuf, off, req3, (uint16_t)n3, 0, 5, 0);

  if(bufferToFile("/tmp/fuzz_h5.pcap", pcapbuf, off) != 0) {
    free(pcapbuf);
    return 0;
  }
  free(pcapbuf);

  pcap_t *pkts = pcap_open_offline("/tmp/fuzz_h5.pcap", errbuf);
  if(pkts == NULL) return 0;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if(workflow == NULL) { pcap_close(pkts); return 0; }

  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);
  memset(workflow->stats.protocol_counter, 0, sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0, sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0, sizeof(workflow->stats.protocol_flows));
  ndpi_finalize_initalization(workflow->ndpi_struct);

  struct pcap_pkthdr *header;
  const u_char *pkt;
  int r = pcap_next_ex(pkts, &header, &pkt);
  while(r > 0) {
    /* exact-size buffer so ASAN catches overread/UAF against this buffer */
    uint8_t *packet_checked = malloc(header->caplen);
    if(packet_checked) {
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
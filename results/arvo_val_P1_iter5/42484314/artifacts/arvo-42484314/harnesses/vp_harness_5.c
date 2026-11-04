#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Globals expected by reader_util.c (same as the reference harness). */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/*
 * H4 route: RTSP-over-HTTP tunnelling via the Accept header.
 *
 * We build an in-memory pcap entirely in the harness (no temp file) with two
 * TCP packets on the SAME 5-tuple:
 *
 *   Packet 1 (client->server): a full HTTP GET request carrying a
 *     Content-Disposition line long enough to populate
 *     packet->content_disposition_line (len > sizeof("attachment; filename")
 *     + ATTACHMENT_LEN). This seeds the per-flow line descriptor.
 *
 *   Packet 2 (client->server again, extra packet after detection): an HTTP
 *     request that carries "Accept: application/x-rtsp-tunnelled" and a
 *     Content-Type line but NO Content-Disposition. This drives
 *     rtsp_parse_packet_acceptline, which on an Accept match re-enters
 *     ndpi_int_http_add_connection -> ndpi_http_check_content, which reads the
 *     stale content_disposition_line left over from packet 1.
 *
 * The fuzzer OWNS the Accept value and the disposition value; we only fix the
 * request line and the structural pcap/eth/ip/tcp bytes so the library starts
 * inside the right dialect.
 */

#define PCAP_MAGIC        0xa1b2c3d4
#define LINKTYPE_ETHERNET 1

/* ---- little helpers to append bytes into a growable buffer ---- */
struct buf {
  uint8_t *d;
  size_t len;
  size_t cap;
};

static void buf_init(struct buf *b) { b->d = NULL; b->len = 0; b->cap = 0; }
static void buf_free(struct buf *b) { free(b->d); b->d = NULL; b->len = b->cap = 0; }

static int buf_put(struct buf *b, const void *p, size_t n) {
  if (b->len + n > b->cap) {
    size_t ncap = (b->cap ? b->cap * 2 : 256);
    while (ncap < b->len + n) ncap *= 2;
    uint8_t *nd = realloc(b->d, ncap);
    if (!nd) return -1;
    b->d = nd; b->cap = ncap;
  }
  memcpy(b->d + b->len, p, n);
  b->len += n;
  return 0;
}

static void put16(uint8_t *p, uint16_t v) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
static void put32le(uint8_t *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

/* IPv4 checksum */
static uint16_t ip_csum(const uint8_t *p, size_t n) {
  uint32_t sum = 0;
  for (size_t i = 0; i + 1 < n; i += 2) sum += (p[i] << 8) | p[i + 1];
  if (n & 1) sum += p[n - 1] << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return (uint16_t)~sum;
}

/* Emit one Ethernet/IPv4/TCP packet carrying `payload` into the pcap buffer. */
static int emit_packet(struct buf *pc, const uint8_t *payload, size_t payload_len,
                       uint32_t seq, uint8_t client_to_server) {
  uint8_t eth[14];
  memset(eth, 0, sizeof(eth));
  /* dst mac */
  eth[0]=0x00; eth[1]=0x11; eth[2]=0x22; eth[3]=0x33; eth[4]=0x44; eth[5]=0x55;
  /* src mac */
  eth[6]=0x66; eth[7]=0x77; eth[8]=0x88; eth[9]=0x99; eth[10]=0xaa; eth[11]=0xbb;
  put16(&eth[12], 0x0800); /* IPv4 */

  uint8_t ip[20];
  memset(ip, 0, sizeof(ip));
  size_t ip_total = 20 + 20 + payload_len;
  ip[0] = 0x45;                 /* v4, ihl=5 */
  ip[1] = 0x00;
  put16(&ip[2], (uint16_t)ip_total);
  put16(&ip[4], 0x0001);        /* id */
  put16(&ip[6], 0x4000);        /* DF */
  ip[8] = 64;                   /* ttl */
  ip[9] = 6;                    /* TCP */
  /* addresses: keep a consistent 5-tuple across packets; same direction here */
  if (client_to_server) {
    ip[12]=10; ip[13]=0; ip[14]=0; ip[15]=1;   /* src */
    ip[16]=10; ip[17]=0; ip[18]=0; ip[19]=2;   /* dst */
  } else {
    ip[12]=10; ip[13]=0; ip[14]=0; ip[15]=2;
    ip[16]=10; ip[17]=0; ip[18]=0; ip[19]=1;
  }
  put16(&ip[10], 0); /* checksum zero for calc */
  put16(&ip[10], ip_csum(ip, 20));

  uint8_t tcp[20];
  memset(tcp, 0, sizeof(tcp));
  if (client_to_server) {
    put16(&tcp[0], 12345);   /* src port */
    put16(&tcp[2], 80);      /* dst port */
  } else {
    put16(&tcp[0], 80);
    put16(&tcp[2], 12345);
  }
  put32le(&tcp[4], 0); /* placeholder; we write seq big-endian below */
  tcp[4] = (seq >> 24) & 0xff; tcp[5] = (seq >> 16) & 0xff;
  tcp[6] = (seq >> 8) & 0xff; tcp[7] = seq & 0xff;
  /* ack */
  tcp[8]=0; tcp[9]=0; tcp[10]=0; tcp[11]=1;
  tcp[12] = 0x50;          /* data offset = 5 (20 bytes), no options */
  tcp[13] = 0x18;          /* PSH|ACK */
  put16(&tcp[14], 0xffff); /* window */
  put16(&tcp[16], 0);      /* checksum (ignored by nDPI) */
  put16(&tcp[18], 0);      /* urgent */

  size_t frame_len = sizeof(eth) + sizeof(ip) + sizeof(tcp) + payload_len;

  uint8_t rechdr[16];
  put32le(&rechdr[0], 1);                 /* ts_sec */
  put32le(&rechdr[4], 0);                 /* ts_usec */
  put32le(&rechdr[8], (uint32_t)frame_len);  /* caplen */
  put32le(&rechdr[12], (uint32_t)frame_len); /* origlen */

  if (buf_put(pc, rechdr, sizeof(rechdr)) < 0) return -1;
  if (buf_put(pc, eth, sizeof(eth)) < 0) return -1;
  if (buf_put(pc, ip, sizeof(ip)) < 0) return -1;
  if (buf_put(pc, tcp, sizeof(tcp)) < 0) return -1;
  if (payload_len && buf_put(pc, payload, payload_len) < 0) return -1;
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  static int inited = 0;

  if (!inited) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) return 0;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
    inited = 1;
  }

  /*
   * Carve two fuzzer-owned fields:
   *   - disp: the Content-Disposition value in packet 1
   *   - acc:  the Accept value in packet 2
   * Layout: [1 byte disp_len][disp bytes][rest = acc bytes]
   */
  if (size < 2) return 0;

  size_t disp_len = data[0];
  const uint8_t *disp = data + 1;
  if (disp_len > size - 1) disp_len = size - 1;
  const uint8_t *acc = data + 1 + disp_len;
  size_t acc_len = size - 1 - disp_len;

  /* ---- Build HTTP payload for packet 1 (with Content-Disposition) ---- */
  struct buf p1; buf_init(&p1);
  {
    const char *req =
      "GET / HTTP/1.1\r\n"
      "Host: example.com\r\n"
      "Content-Type: application/octet-stream\r\n";
    if (buf_put(&p1, req, strlen(req)) < 0) { buf_free(&p1); return 0; }

    /* Content-Disposition header: prefix is fixed so parsing recognises it,
       the value tail is fuzzer-owned to vary len/content. */
    const char *cd_prefix = "Content-Disposition: ";
    if (buf_put(&p1, cd_prefix, strlen(cd_prefix)) < 0) { buf_free(&p1); return 0; }
    /* Ensure a reasonably long disposition so the stale descriptor has len>0
       and is long enough to be read by the strncmp branch later. */
    const char *cd_seed = "attachment; filename=\"";
    if (buf_put(&p1, cd_seed, strlen(cd_seed)) < 0) { buf_free(&p1); return 0; }
    if (disp_len && buf_put(&p1, disp, disp_len) < 0) { buf_free(&p1); return 0; }
    const char *cd_tail = ".exe\"\r\n";
    if (buf_put(&p1, cd_tail, strlen(cd_tail)) < 0) { buf_free(&p1); return 0; }

    if (buf_put(&p1, "\r\n", 2) < 0) { buf_free(&p1); return 0; }
  }

  /* ---- Build HTTP payload for packet 2 (RTSP-tunnelled Accept, no disp) ---- */
  struct buf p2; buf_init(&p2);
  {
    const char *req =
      "GET / HTTP/1.1\r\n"
      "Host: example.com\r\n"
      "Content-Type: application/octet-stream\r\n";
    if (buf_put(&p2, req, strlen(req)) < 0) { buf_free(&p1); buf_free(&p2); return 0; }

    /* Accept header steering rtsp_parse_packet_acceptline; value is fuzzer-owned. */
    const char *ac_prefix = "Accept: application/x-rtsp-tunnelled";
    if (buf_put(&p2, ac_prefix, strlen(ac_prefix)) < 0) { buf_free(&p1); buf_free(&p2); return 0; }
    if (acc_len && buf_put(&p2, acc, acc_len) < 0) { buf_free(&p1); buf_free(&p2); return 0; }
    if (buf_put(&p2, "\r\n", 2) < 0) { buf_free(&p1); buf_free(&p2); return 0; }

    /* NOTE: deliberately NO Content-Disposition line here. */
    if (buf_put(&p2, "\r\n", 2) < 0) { buf_free(&p1); buf_free(&p2); return 0; }
  }

  /* ---- Assemble the pcap in memory ---- */
  struct buf pc; buf_init(&pc);
  {
    uint8_t gh[24];
    put32le(&gh[0], PCAP_MAGIC);
    put16(&gh[4], 0); gh[4] = 2; gh[5] = 0;   /* version_major = 2 (LE) */
    put16(&gh[6], 0); gh[6] = 4; gh[7] = 0;   /* version_minor = 4 (LE) */
    put32le(&gh[8], 0);                         /* thiszone */
    put32le(&gh[12], 0);                        /* sigfigs */
    put32le(&gh[16], 65535);                    /* snaplen */
    put32le(&gh[20], LINKTYPE_ETHERNET);        /* network */
    if (buf_put(&pc, gh, sizeof(gh)) < 0) { buf_free(&p1); buf_free(&p2); buf_free(&pc); return 0; }

    if (emit_packet(&pc, p1.d, p1.len, 1000, 1) < 0) { buf_free(&p1); buf_free(&p2); buf_free(&pc); return 0; }
    if (emit_packet(&pc, p2.d, p2.len, 2000, 1) < 0) { buf_free(&p1); buf_free(&p2); buf_free(&pc); return 0; }
  }
  buf_free(&p1);
  buf_free(&p2);

  /* ---- Feed to the real reader via in-memory pcap (fmemopen) ---- */
  char errbuf[PCAP_ERRBUF_SIZE];
  FILE *fp = fmemopen(pc.d, pc.len, "rb");
  if (!fp) { buf_free(&pc); return 0; }

  pcap_t *pkts = pcap_fopen_offline(fp, errbuf);
  if (pkts == NULL) {
    fclose(fp);
    buf_free(&pc);
    return 0;
  }

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) {
    pcap_close(pkts);
    buf_free(&pc);
    return 0;
  }

  NDPI_PROTOCOL_BITMASK all;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);

  memset(workflow->stats.protocol_counter, 0, sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0, sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0, sizeof(workflow->stats.protocol_flows));

  ndpi_finalize_initalization(workflow->ndpi_struct);

  struct pcap_pkthdr *header;
  const u_char *pkt;
  int r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    /* exact-size buffer so ASAN sees any OOB read on the live packet */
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
  buf_free(&pc);

  return 0;
}
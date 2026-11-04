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

/* ---- helpers to build a minimal pcap stream in memory ---- */

static void put_u32(uint8_t *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
  p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
static void put_u16(uint8_t *p, uint16_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
}
static void put_be16(uint8_t *p, uint16_t v) {
  p[0] = (v >> 8) & 0xff; p[1] = v & 0xff;
}
static void put_be32(uint8_t *p, uint32_t v) {
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff;
  p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}

/*
 * Build an Ethernet + IPv4 + TCP frame carrying `payload`.
 * seq is the TCP sequence number so that both packets belong to the
 * same reassembled flow. Returns bytes written into out.
 */
static size_t build_frame(uint8_t *out, const uint8_t *payload, size_t plen,
                          uint32_t seq) {
  size_t off = 0;
  uint8_t *eth = out;
  /* Ethernet: dst, src, ethertype=0x0800 */
  memset(eth, 0, 14);
  eth[0] = 0x02; eth[5] = 0x01;         /* dst mac */
  eth[6] = 0x02; eth[11] = 0x02;        /* src mac */
  put_be16(&eth[12], 0x0800);
  off += 14;

  uint8_t *ip = out + off;
  size_t ip_hdr_len = 20;
  size_t tcp_hdr_len = 20;
  size_t ip_total = ip_hdr_len + tcp_hdr_len + plen;
  memset(ip, 0, ip_hdr_len);
  ip[0] = 0x45;                          /* version 4, ihl 5 */
  ip[1] = 0x00;                          /* tos */
  put_be16(&ip[2], (uint16_t)ip_total);  /* total length */
  put_be16(&ip[4], 0x0001);              /* id */
  put_be16(&ip[6], 0x4000);              /* flags: DF */
  ip[8] = 64;                            /* ttl */
  ip[9] = 6;                             /* protocol = TCP */
  put_be16(&ip[10], 0);                  /* checksum (ignored) */
  put_be32(&ip[12], 0x0a000001);         /* src 10.0.0.1 */
  put_be32(&ip[16], 0x0a000002);         /* dst 10.0.0.2 */
  off += ip_hdr_len;

  uint8_t *tcp = out + off;
  memset(tcp, 0, tcp_hdr_len);
  put_be16(&tcp[0], 12345);              /* src port */
  put_be16(&tcp[2], 80);                 /* dst port (HTTP) */
  put_be32(&tcp[4], seq);                /* seq */
  put_be32(&tcp[8], 0);                  /* ack */
  tcp[12] = (uint8_t)((tcp_hdr_len / 4) << 4); /* data offset */
  tcp[13] = 0x18;                        /* PSH | ACK */
  put_be16(&tcp[14], 0xffff);            /* window */
  off += tcp_hdr_len;

  if (plen > 0) {
    memcpy(out + off, payload, plen);
    off += plen;
  }
  return off;
}

/* append one pcap record (header + frame data) */
static size_t append_record(uint8_t *out, size_t off, uint32_t ts_sec,
                            const uint8_t *frame, size_t flen) {
  uint8_t *rec = out + off;
  put_u32(&rec[0], ts_sec);       /* ts_sec */
  put_u32(&rec[4], 0);            /* ts_usec */
  put_u32(&rec[8], (uint32_t)flen);  /* incl_len */
  put_u32(&rec[12], (uint32_t)flen); /* orig_len */
  memcpy(rec + 16, frame, flen);
  return off + 16 + flen;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL)
      return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
  }

  /* carve: use the whole fuzz input as mutable HTTP header material.
     We splice it into fixed request-line scaffolds, so the fuzzer owns
     the header lines and their lengths. */
  if (size < 4)
    return 0;

  /* --- Packet 1 payload: HTTP request carrying Content-Disposition --- */
  /* The over-long filename and extra headers come from the fuzz bytes. */
  static const char p1_pre[] =
    "GET /a HTTP/1.1\r\n"
    "Host: x\r\n"
    "Content-Type: application/octet-stream\r\n"
    "Content-Disposition: attachment; filename=";
  static const char crlf2[] = "\r\n\r\n";

  /* --- Packet 2 payload: request with RTSP tunnelled Accept + Content-Type,
     no Content-Disposition. This drives rtsp_parse_packet_acceptline. --- */
  static const char p2_pre[] =
    "GET /b HTTP/1.1\r\n"
    "Host: y\r\n"
    "Accept: application/x-rtsp-tunnelled\r\n"
    "Content-Type: ";

  /* Split fuzz bytes: first half -> packet 1 filename field,
     second half -> packet 2 Content-Type value. */
  size_t half = size / 2;
  size_t n1 = half;
  size_t n2 = size - half;

  /* Cap the spliced lengths so frames stay reasonable. */
  if (n1 > 2048) n1 = 2048;
  if (n2 > 2048) n2 = 2048;

  /* Build packet 1 payload */
  size_t p1_cap = sizeof(p1_pre) + n1 + sizeof(crlf2) + 8;
  uint8_t *p1 = malloc(p1_cap);
  if (!p1) return 0;
  size_t p1_len = 0;
  memcpy(p1 + p1_len, p1_pre, sizeof(p1_pre) - 1); p1_len += sizeof(p1_pre) - 1;
  /* filename value from fuzz bytes; sanitize CR/LF so it stays one line */
  for (size_t i = 0; i < n1; i++) {
    uint8_t c = data[i];
    if (c == '\r' || c == '\n' || c == 0) c = 'A';
    p1[p1_len++] = c;
  }
  memcpy(p1 + p1_len, crlf2, sizeof(crlf2) - 1); p1_len += sizeof(crlf2) - 1;

  /* Build packet 2 payload */
  size_t p2_cap = sizeof(p2_pre) + n2 + sizeof(crlf2) + 8;
  uint8_t *p2 = malloc(p2_cap);
  if (!p2) { free(p1); return 0; }
  size_t p2_len = 0;
  memcpy(p2 + p2_len, p2_pre, sizeof(p2_pre) - 1); p2_len += sizeof(p2_pre) - 1;
  for (size_t i = 0; i < n2; i++) {
    uint8_t c = data[half + i];
    if (c == '\r' || c == '\n' || c == 0) c = 'v';
    p2[p2_len++] = c;
  }
  memcpy(p2 + p2_len, crlf2, sizeof(crlf2) - 1); p2_len += sizeof(crlf2) - 1;

  /* --- Assemble the two frames --- */
  uint8_t *frame1 = malloc(14 + 20 + 20 + p1_len);
  uint8_t *frame2 = malloc(14 + 20 + 20 + p2_len);
  if (!frame1 || !frame2) { free(p1); free(p2); free(frame1); free(frame2); return 0; }

  size_t f1len = build_frame(frame1, p1, p1_len, 1000);
  size_t f2len = build_frame(frame2, p2, p2_len, 1000 + (uint32_t)p1_len);

  /* --- Assemble the pcap stream --- */
  size_t pcap_cap = 24 + (16 + f1len) + (16 + f2len) + 64;
  uint8_t *pcapbuf = malloc(pcap_cap);
  if (!pcapbuf) { free(p1); free(p2); free(frame1); free(frame2); return 0; }

  size_t off = 0;
  /* pcap global header, little-endian, linktype EN10MB (1) */
  put_u32(&pcapbuf[0], 0xa1b2c3d4);  /* magic */
  put_u16(&pcapbuf[4], 2);           /* version major */
  put_u16(&pcapbuf[6], 4);           /* version minor */
  put_u32(&pcapbuf[8], 0);           /* thiszone */
  put_u32(&pcapbuf[12], 0);          /* sigfigs */
  put_u32(&pcapbuf[16], 65535);      /* snaplen */
  put_u32(&pcapbuf[20], 1);          /* linktype = Ethernet */
  off = 24;

  off = append_record(pcapbuf, off, 1, frame1, f1len);
  off = append_record(pcapbuf, off, 2, frame2, f2len);

  free(p1); free(p2); free(frame1); free(frame2);

  /* --- Write to temp file and open with libpcap (matches reference) --- */
  const char *fname = "/tmp/fuzz_rtsp.pcap";
  {
    FILE *fd = fopen(fname, "wb");
    if (!fd) { free(pcapbuf); return 0; }
    if (fwrite(pcapbuf, 1, off, fd) != off) { fclose(fd); free(pcapbuf); return 0; }
    fclose(fd);
  }
  free(pcapbuf);

  pcap_t *pkts = pcap_open_offline(fname, errbuf);
  if (pkts == NULL)
    return 0;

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
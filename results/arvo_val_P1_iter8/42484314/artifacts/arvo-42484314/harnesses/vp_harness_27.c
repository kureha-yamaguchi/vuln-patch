#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Globals expected by reader_util.c / ndpi example code */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16;
u_int8_t max_num_tcp_dissected_pkts = 80;

static int bufferToFile(const char *name, const uint8_t *Data, size_t Size) {
  FILE *fd;
  if (remove(name) != 0) {
    if (errno != ENOENT) {
      return -1;
    }
  }
  fd = fopen(name, "wb");
  if (fd == NULL) {
    return -2;
  }
  if (fwrite(Data, 1, Size, fd) != Size) {
    fclose(fd);
    return -3;
  }
  fclose(fd);
  return 0;
}

/* Run a byte buffer through the full workflow exactly like the reference harness. */
static void run_pcap_buffer(const char *path, const uint8_t *buf, size_t len) {
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;
  struct ndpi_workflow *workflow;

  if (bufferToFile(path, buf, len) != 0)
    return;

  pkts = pcap_open_offline(path, errbuf);
  if (pkts == NULL)
    return;

  workflow = ndpi_workflow_init(prefs, pkts);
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

/*
 * NEW ROUTE (H4): build an RTSP-over-TCP dialect pcap in-memory so the fuzzer
 * starts inside the RTSP branch that reaches
 *   rtsp_parse_packet_acceptline -> ndpi_int_http_add_connection -> ndpi_http_check_content.
 *
 * We construct a classic libpcap file (not pcap-ng) carrying several TCP
 * segments to/from port 554. The RTSP method/header text is spliced from the
 * fuzz bytes so libFuzzer owns it. Multiple segments drive the extra-packet
 * re-entry (check_extra_packets / ndpi_search_http_tcp_again) that is the heart
 * of the stale-pointer root cause.
 */

/* little-endian helpers */
static void put16(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void put32(uint8_t *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
/* big-endian helpers (network order for IP/TCP) */
static void nput16(uint8_t *p, uint16_t v) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
static void nput32(uint8_t *p, uint32_t v) {
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}

/* Append one TCP/IPv4 frame (Ethernet-less, DLT_RAW) with the given payload. */
static size_t append_raw_tcp_record(uint8_t *out, size_t cap, size_t off,
                                    uint32_t saddr, uint32_t daddr,
                                    uint16_t sport, uint16_t dport,
                                    uint32_t seq, uint32_t ack,
                                    const uint8_t *payload, uint16_t plen) {
  const uint16_t iphlen = 20, tcphlen = 20;
  uint16_t totlen = iphlen + tcphlen + plen;
  size_t need = 16 /* pcap rec hdr */ + totlen;
  uint8_t *rec, *ip, *tcp, *pl;

  if (off + need > cap)
    return off;

  rec = out + off;
  /* pcap record header: ts_sec, ts_usec, caplen, len */
  put32(rec + 0, 1);
  put32(rec + 4, 0);
  put32(rec + 8, totlen);
  put32(rec + 12, totlen);

  ip = rec + 16;
  /* IPv4 header */
  ip[0] = 0x45;            /* version 4, ihl 5 */
  ip[1] = 0x00;            /* tos */
  nput16(ip + 2, totlen);  /* total length */
  nput16(ip + 4, 0x0001);  /* id */
  nput16(ip + 6, 0x0000);  /* flags/frag */
  ip[8] = 64;              /* ttl */
  ip[9] = 6;               /* protocol TCP */
  nput16(ip + 10, 0);      /* checksum (ignored) */
  nput32(ip + 12, saddr);
  nput32(ip + 16, daddr);

  tcp = ip + iphlen;
  nput16(tcp + 0, sport);
  nput16(tcp + 2, dport);
  nput32(tcp + 4, seq);
  nput32(tcp + 8, ack);
  tcp[12] = (tcphlen / 4) << 4; /* data offset */
  tcp[13] = 0x18;               /* PSH|ACK */
  nput16(tcp + 14, 0xffff);     /* window */
  nput16(tcp + 16, 0);          /* checksum */
  nput16(tcp + 18, 0);          /* urg */

  pl = tcp + tcphlen;
  if (plen)
    memcpy(pl, payload, plen);

  return off + need;
}

static void write_pcap_global_header_raw(uint8_t *out) {
  /* classic libpcap global header, little endian, DLT_RAW (12) */
  put32(out + 0, 0xa1b2c3d4); /* magic */
  put16(out + 4, 2);          /* version major */
  put16(out + 6, 4);          /* version minor */
  put32(out + 8, 0);          /* thiszone */
  put32(out + 12, 0);         /* sigfigs */
  put32(out + 16, 65535);     /* snaplen */
  put32(out + 20, 12);        /* DLT_RAW */
}

static void run_rtsp_variant(const uint8_t *data, size_t size) {
  /* Carve a chunk of header text from the fuzz bytes. */
  char hdr[256];
  size_t hdrlen;
  size_t i;
  uint8_t *out;
  size_t cap, off;
  uint8_t seg[1024];
  int n;

  hdrlen = size;
  if (hdrlen > 200) hdrlen = 200;
  for (i = 0; i < hdrlen; i++) {
    unsigned char c = data[i];
    /* keep header text printable-ish so it survives line parsing */
    if (c == '\r' || c == '\n') c = ' ';
    if (c < 0x20 || c > 0x7e) c = 'a';
    hdr[i] = (char)c;
  }
  hdr[hdrlen] = '\0';

  cap = 24 + 4 * (16 + 1024);
  out = malloc(cap);
  if (out == NULL)
    return;

  write_pcap_global_header_raw(out);
  off = 24;

  /* Segment 1: RTSP request with Accept header (reaches rtsp_parse_packet_acceptline). */
  n = snprintf((char *)seg, sizeof(seg),
               "DESCRIBE rtsp://%s/stream RTSP/1.0\r\n"
               "CSeq: 1\r\n"
               "Accept: application/sdp\r\n"
               "User-Agent: %s\r\n"
               "\r\n",
               hdr, hdr);
  if (n < 0) n = 0;
  if ((size_t)n > sizeof(seg)) n = sizeof(seg);
  off = append_raw_tcp_record(out, cap, off,
                              0x0a000001, 0x0a000002, 50000, 554,
                              1000, 1, seg, (uint16_t)n);

  /* Segment 2: RTSP/HTTP-ish response carrying Content-Type / Content-Disposition
     so content_line / content_disposition_line pointers get populated. */
  n = snprintf((char *)seg, sizeof(seg),
               "RTSP/1.0 200 OK\r\n"
               "CSeq: 1\r\n"
               "Content-Type: application/%s\r\n"
               "Content-Disposition: attachment; filename=%s.exe\r\n"
               "Content-Length: 4\r\n"
               "\r\n"
               "DATA",
               hdr, hdr);
  if (n < 0) n = 0;
  if ((size_t)n > sizeof(seg)) n = sizeof(seg);
  off = append_raw_tcp_record(out, cap, off,
                              0x0a000002, 0x0a000001, 554, 50000,
                              1, 1000 + 1, seg, (uint16_t)n);

  /* Segment 3: extra packet to drive the extra-packets re-entry
     (ndpi_process_extra_packet -> ndpi_search_http_tcp_again). */
  n = snprintf((char *)seg, sizeof(seg),
               "GET_PARAMETER rtsp://%s/stream RTSP/1.0\r\n"
               "CSeq: 2\r\n"
               "Content-Type: audio/%s\r\n"
               "\r\n",
               hdr, hdr);
  if (n < 0) n = 0;
  if ((size_t)n > sizeof(seg)) n = sizeof(seg);
  off = append_raw_tcp_record(out, cap, off,
                              0x0a000001, 0x0a000002, 50000, 554,
                              1000 + (uint32_t)n, 2, seg, (uint16_t)n);

  /* Segment 4: another extra packet in the opposite direction. */
  n = snprintf((char *)seg, sizeof(seg),
               "RTSP/1.0 200 OK\r\n"
               "CSeq: 2\r\n"
               "Content-Type: video/%s\r\n"
               "\r\n",
               hdr);
  if (n < 0) n = 0;
  if ((size_t)n > sizeof(seg)) n = sizeof(seg);
  off = append_raw_tcp_record(out, cap, off,
                              0x0a000002, 0x0a000001, 554, 50000,
                              2, 3000, seg, (uint16_t)n);

  run_pcap_buffer("/tmp/fuzz_rtsp.pcap", out, off);

  free(out);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) {
      return 0;
    }
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /* NEW ROUTE FIRST: drive the synthetic RTSP dialect so that on the fixed
     build the whole harness runs and the fuzzer explores this path. */
  if (size >= 1)
    run_rtsp_variant(data, size);

  /* ANCHOR: feed the raw fuzz bytes to the API exactly as the reference
     harness does (write to pcap file, process every packet). This preserves
     the recorded PoC's byte-to-API mapping so it still triggers. */
  run_pcap_buffer("/tmp/fuzz.pcap", data, size);

  return 0;
}
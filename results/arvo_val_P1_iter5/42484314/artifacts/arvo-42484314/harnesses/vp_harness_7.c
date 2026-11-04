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

/* -------- pcap/eth/ip/tcp scaffold builders for the RTSP-Accept route -------- */

/* pcap global header, little-endian, DLT_EN10MB(1) */
static const uint8_t pcap_global_hdr[24] = {
  0xd4, 0xc3, 0xb2, 0xa1, /* magic */
  0x02, 0x00, 0x04, 0x00, /* version 2.4 */
  0x00, 0x00, 0x00, 0x00, /* thiszone */
  0x00, 0x00, 0x00, 0x00, /* sigfigs */
  0x00, 0x00, 0x04, 0x00, /* snaplen 262144 */
  0x01, 0x00, 0x00, 0x00  /* DLT_EN10MB */
};

static void put_le32(uint8_t *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
static void put_be16(uint8_t *p, uint16_t v) {
  p[0] = (v >> 8) & 0xff; p[1] = v & 0xff;
}
static void put_be32(uint8_t *p, uint32_t v) {
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}

/* Append one Ethernet/IPv4/TCP frame carrying 'payload' into buffer 'out'.
   seqno is used to vary sequence numbers; dir flips src/dst. */
static size_t append_frame(uint8_t *out, size_t off,
                           const uint8_t *payload, uint16_t payload_len,
                           uint32_t seqno, int dir) {
  size_t rec_hdr = off;
  size_t frame = off + 16; /* after pcap record header */

  uint16_t eth = 14;
  uint16_t ip_hl = 20;
  uint16_t tcp_hl = 20;
  uint16_t ip_total = ip_hl + tcp_hl + payload_len;
  uint16_t caplen = eth + ip_total;

  uint8_t *p = out + frame;

  /* Ethernet */
  uint8_t dmac[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
  uint8_t smac[6] = {0x66,0x77,0x88,0x99,0xaa,0xbb};
  if (dir) { memcpy(p, smac, 6); memcpy(p+6, dmac, 6); }
  else     { memcpy(p, dmac, 6); memcpy(p+6, smac, 6); }
  put_be16(p+12, 0x0800); /* IPv4 */

  /* IPv4 */
  uint8_t *ip = p + 14;
  ip[0] = 0x45;          /* version 4, ihl 5 */
  ip[1] = 0x00;
  put_be16(ip+2, ip_total);
  put_be16(ip+4, 0x0001);
  put_be16(ip+6, 0x4000); /* DF */
  ip[8] = 64;             /* ttl */
  ip[9] = 6;              /* TCP */
  put_be16(ip+10, 0x0000);
  if (dir) {
    put_be32(ip+12, 0x0a000002); /* src 10.0.0.2 */
    put_be32(ip+16, 0x0a000001); /* dst 10.0.0.1 */
  } else {
    put_be32(ip+12, 0x0a000001); /* src 10.0.0.1 */
    put_be32(ip+16, 0x0a000002); /* dst 10.0.0.2 */
  }

  /* TCP */
  uint8_t *tcp = ip + 20;
  if (dir) {
    put_be16(tcp+0, 80);    /* src port */
    put_be16(tcp+2, 40000); /* dst port */
  } else {
    put_be16(tcp+0, 40000); /* src port */
    put_be16(tcp+2, 80);    /* dst port */
  }
  put_be32(tcp+4, seqno);   /* seq */
  put_be32(tcp+8, 1);       /* ack */
  tcp[12] = 0x50;           /* data offset 5 */
  tcp[13] = 0x18;           /* PSH|ACK */
  put_be16(tcp+14, 0x7210); /* window */
  put_be16(tcp+16, 0x0000); /* checksum (ignored) */
  put_be16(tcp+18, 0x0000); /* urg */

  if (payload_len)
    memcpy(tcp + 20, payload, payload_len);

  /* pcap record header */
  uint8_t *rh = out + rec_hdr;
  put_le32(rh+0, 1000 + seqno);  /* ts_sec */
  put_le32(rh+4, 0);             /* ts_usec */
  put_le32(rh+8, caplen);        /* caplen */
  put_le32(rh+12, caplen);       /* len */

  return frame + caplen;
}

/* Build a two-packet HTTP flow pcap exploring H4 (RTSP Accept header):
   pkt1: GET request with a Content-Disposition header (sets the stale descriptor)
   pkt2: GET request with Accept: application/x-rtsp-tunnelled + Content-Type, no disposition.
   The disposition and accept values are carved from fuzz bytes. */
static size_t build_rtsp_pcap(uint8_t *out, size_t outcap,
                              const uint8_t *data, size_t size) {
  size_t off = 0;
  if (outcap < sizeof(pcap_global_hdr)) return 0;
  memcpy(out, pcap_global_hdr, sizeof(pcap_global_hdr));
  off = sizeof(pcap_global_hdr);

  /* carve a fuzzed disposition filename suffix and an accept value */
  char disp_val[128];
  char acc_val[128];

  size_t half = size / 2;
  size_t dlen = half < 60 ? half : 60;
  size_t alen = (size - half) < 60 ? (size - half) : 60;

  /* build a plausible disposition value, splicing fuzz bytes as the filename */
  {
    size_t n = 0;
    const char *pfx = "attachment; filename=";
    for (const char *q = pfx; *q && n < sizeof(disp_val)-1; q++) disp_val[n++] = *q;
    for (size_t i = 0; i < dlen && n < sizeof(disp_val)-1; i++) {
      char c = (char)data[i];
      if (c == '\r' || c == '\n' || c == '\0') c = 'x';
      disp_val[n++] = c;
    }
    disp_val[n] = '\0';
  }
  {
    size_t n = 0;
    for (size_t i = 0; i < alen && n < sizeof(acc_val)-1; i++) {
      char c = (char)data[half + i];
      if (c == '\r' || c == '\n' || c == '\0') c = 'x';
      acc_val[n++] = c;
    }
    acc_val[n] = '\0';
  }

  /* packet 1: request carrying Content-Disposition */
  {
    char p1[512];
    int l1 = snprintf(p1, sizeof(p1),
      "GET / HTTP/1.1\r\n"
      "Host: example.com\r\n"
      "User-Agent: fuzz\r\n"
      "Content-Type: text/html\r\n"
      "Content-Disposition: %s\r\n"
      "\r\n", disp_val);
    if (l1 < 0) return off;
    if (l1 > (int)sizeof(p1)) l1 = sizeof(p1);
    off = append_frame(out, off, (const uint8_t *)p1, (uint16_t)l1, 1000, 0);
  }

  /* packet 2: request with RTSP tunnelling Accept + Content-Type, no disposition */
  {
    char p2[512];
    int l2 = snprintf(p2, sizeof(p2),
      "GET / HTTP/1.1\r\n"
      "Host: example.com\r\n"
      "Accept: application/x-rtsp-tunnelled%s\r\n"
      "Content-Type: application/octet-stream\r\n"
      "\r\n", acc_val);
    if (l2 < 0) return off;
    if (l2 > (int)sizeof(p2)) l2 = sizeof(p2);
    off = append_frame(out, off, (const uint8_t *)p2, (uint16_t)l2, 2000, 0);
  }

  return off;
}

static void run_pcap_file(const char *path) {
  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *pkts = pcap_open_offline(path, errbuf);
  if (pkts == NULL)
    return;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) {
    pcap_close(pkts);
    return;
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
    uint8_t *packet_checked = malloc(header->caplen);
    if (packet_checked == NULL) break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL)
      return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /* ---------------------------------------------------------------------
   * Route 1 (PoC fidelity): feed the raw fuzz bytes as a pcap, exactly as
   * the reference harness does. This keeps the recorded PoC valid and lets
   * the fuzzer explore the original multi-packet HTTP crash.
   * ------------------------------------------------------------------- */
  if (bufferToFile("/tmp/fuzz_ref.pcap", Data, Size) == 0) {
    run_pcap_file("/tmp/fuzz_ref.pcap");
  }

  /* ---------------------------------------------------------------------
   * Route 2 (H4 exploration): synthesise an RTSP-over-HTTP tunnelling flow
   * whose Accept and Content-Disposition values are carved from the same
   * fuzz bytes. This drives rtsp_parse_packet_acceptline ->
   * ndpi_int_http_add_connection -> ndpi_http_check_content, reaching the
   * stale content_disposition_line read via a call site the PoC path does
   * not use. On the fixed build this whole route runs and keeps exploring.
   * ------------------------------------------------------------------- */
  if (Size >= 4) {
    static uint8_t outbuf[4096];
    size_t n = build_rtsp_pcap(outbuf, sizeof(outbuf), Data, Size);
    if (n > sizeof(pcap_global_hdr)) {
      if (bufferToFile("/tmp/fuzz_rtsp.pcap", outbuf, n) == 0) {
        run_pcap_file("/tmp/fuzz_rtsp.pcap");
      }
    }
  }

  return 0;
}
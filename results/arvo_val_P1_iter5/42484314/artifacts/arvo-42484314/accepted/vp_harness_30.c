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

/* ---- Minimal pcap container builder (LINKTYPE_ETHERNET, little-endian) ---- */

static void put32(uint8_t **p, uint32_t v) {
  (*p)[0] = v & 0xff; (*p)[1] = (v >> 8) & 0xff;
  (*p)[2] = (v >> 16) & 0xff; (*p)[3] = (v >> 24) & 0xff;
  *p += 4;
}
static void put16(uint8_t **p, uint16_t v) {
  (*p)[0] = v & 0xff; (*p)[1] = (v >> 8) & 0xff;
  *p += 2;
}

/* checksum helper for IP header */
static uint16_t ip_checksum(const uint8_t *buf, int len) {
  uint32_t sum = 0;
  for (int i = 0; i + 1 < len; i += 2)
    sum += (buf[i] << 8) | buf[i + 1];
  if (len & 1)
    sum += buf[len - 1] << 8;
  while (sum >> 16)
    sum = (sum & 0xffff) + (sum >> 16);
  return (uint16_t)(~sum);
}

/*
 * Build one Ethernet/IPv4/TCP frame carrying `payload` and append (pcap record
 * header + frame) into *out at offset *off. direction: 0 = client->server,
 * 1 = server->client (flips ports so the flow is the same 5-tuple).
 * seq is used so both directions advance (very loosely).
 */
static void append_http_packet(uint8_t *out, size_t *off,
                               const char *payload, size_t plen,
                               int direction, uint32_t ts_sec,
                               uint32_t seq) {
  uint8_t frame[1600];
  uint8_t *f = frame;

  /* Ethernet header (14 bytes) */
  static const uint8_t dmac[6] = {0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
  static const uint8_t smac[6] = {0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb};
  if (direction == 0) {
    memcpy(f, dmac, 6); f += 6;
    memcpy(f, smac, 6); f += 6;
  } else {
    memcpy(f, smac, 6); f += 6;
    memcpy(f, dmac, 6); f += 6;
  }
  put16(&f, 0x0800); /* IPv4 */

  uint8_t *ip = f;
  int ip_total = 20 + 20 + (int)plen;
  f[0] = 0x45;             /* ver=4, ihl=5 */
  f[1] = 0x00;             /* dscp */
  f[2] = (ip_total >> 8) & 0xff;
  f[3] = ip_total & 0xff;
  f[4] = 0x00; f[5] = 0x00; /* id */
  f[6] = 0x40; f[7] = 0x00; /* flags DF */
  f[8] = 0x40;             /* ttl */
  f[9] = 0x06;             /* proto TCP */
  f[10] = 0x00; f[11] = 0x00; /* checksum placeholder */
  if (direction == 0) {
    f[12] = 10; f[13] = 0; f[14] = 0; f[15] = 1;  /* src 10.0.0.1 */
    f[16] = 10; f[17] = 0; f[18] = 0; f[19] = 2;  /* dst 10.0.0.2 */
  } else {
    f[12] = 10; f[13] = 0; f[14] = 0; f[15] = 2;
    f[16] = 10; f[17] = 0; f[18] = 0; f[19] = 1;
  }
  uint16_t ipc = ip_checksum(ip, 20);
  f[10] = (ipc >> 8) & 0xff;
  f[11] = ipc & 0xff;
  f += 20;

  /* TCP header (20 bytes) */
  uint16_t sport = (direction == 0) ? 12345 : 80;
  uint16_t dport = (direction == 0) ? 80 : 12345;
  put16(&f, sport);
  put16(&f, dport);
  put32(&f, seq);          /* seq */
  put32(&f, 1);            /* ack */
  f[0] = 0x50;             /* data offset 5 */
  f[1] = 0x18;             /* PSH|ACK */
  f += 2;
  put16(&f, 0xffff);       /* window */
  put16(&f, 0x0000);       /* checksum (ignored by dissector) */
  put16(&f, 0x0000);       /* urg ptr */

  /* payload */
  memcpy(f, payload, plen);
  f += plen;

  int frame_len = (int)(f - frame);

  /* pcap record header */
  uint8_t *o = out + *off;
  put32(&o, ts_sec);
  put32(&o, 0);                /* ts_usec */
  put32(&o, (uint32_t)frame_len); /* caplen */
  put32(&o, (uint32_t)frame_len); /* len */
  memcpy(o, frame, frame_len);
  o += frame_len;

  *off = (size_t)(o - out);
}

/* Run a byte buffer (already a pcap file) through the full reader pipeline. */
static void run_pcap_bytes(const uint8_t *buf, size_t len) {
  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  NDPI_PROTOCOL_BITMASK all;

  if (bufferToFile("/tmp/fuzz.pcap", buf, len) != 0)
    return;

  pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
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

  /*
   * ANCHOR: feed the raw bytes to the exact same API the reference harness
   * uses, with the exact same mapping (whole file -> pcap -> workflow). This
   * keeps the recorded PoC a valid, crashing seed for the known site.
   */
  run_pcap_bytes(data, size);

  /*
   * EXPLORE (H4): build a synthetic 2-packet HTTP flow IN THE HARNESS so the
   * fuzzer starts inside the RTSP-over-HTTP dialect.
   *
   *  Packet 1 (client->server): an HTTP request carrying Content-Disposition
   *           with a large filename, so content_disposition_line gets set and
   *           survives into the next packet's descriptors.
   *  Packet 2 (client->server, extra packet): a GET request carrying
   *           "Accept: application/x-rtsp-tunnelled" plus a Content-Type but
   *           NO Content-Disposition, driving rtsp_parse_packet_acceptline ->
   *           ndpi_int_http_add_connection -> ndpi_http_check_content on the
   *           stale content_disposition_line.
   *
   * The fuzzer owns the Accept value and the disposition filename via carved
   * bytes, so this site sees attacker-controlled lengths/contents.
   */
  {
    /* Carve two controllable chunks from the fuzz input. */
    size_t half = size / 2;
    const uint8_t *chunk_a = data;            /* disposition filename seed */
    size_t len_a = half;
    const uint8_t *chunk_b = data + half;     /* accept value seed */
    size_t len_b = size - half;

    /* bound them so frames stay within buffer */
    if (len_a > 300) len_a = 300;
    if (len_b > 300) len_b = 300;

    char p1[1024];
    char p2[1024];
    int n1, n2;

    /* Build filename string from carved bytes (printable-ish, no CR/LF). */
    char fname[320];
    size_t fi = 0;
    for (size_t i = 0; i < len_a && fi < sizeof(fname) - 1; i++) {
      uint8_t c = chunk_a[i];
      if (c == '\r' || c == '\n' || c == 0)
        c = 'A';
      fname[fi++] = (char)c;
    }
    /* ensure the filename is long enough to pass the length gate */
    while (fi < 40 && fi < sizeof(fname) - 1)
      fname[fi++] = 'A';
    fname[fi] = '\0';

    /* Build accept value from carved bytes, but seed the RTSP marker. */
    char accept_val[320];
    const char *rtsp_marker = "application/x-rtsp-tunnelled";
    size_t ai = 0;
    for (; rtsp_marker[ai] && ai < sizeof(accept_val) - 1; ai++)
      accept_val[ai] = rtsp_marker[ai];
    for (size_t i = 0; i < len_b && ai < sizeof(accept_val) - 1; i++) {
      uint8_t c = chunk_b[i];
      if (c == '\r' || c == '\n' || c == 0)
        c = 'x';
      accept_val[ai++] = (char)c;
    }
    accept_val[ai] = '\0';

    /* Packet 1: HTTP request with Content-Disposition (sets stale descriptor) */
    n1 = snprintf(p1, sizeof(p1),
                  "GET / HTTP/1.1\r\n"
                  "Host: host.example\r\n"
                  "Content-Type: application/octet-stream\r\n"
                  "Content-Disposition: attachment; filename=%s\r\n"
                  "\r\n",
                  fname);

    /* Packet 2: request with Accept RTSP + Content-Type, NO disposition */
    n2 = snprintf(p2, sizeof(p2),
                  "GET / HTTP/1.1\r\n"
                  "Host: host.example\r\n"
                  "Accept: %s\r\n"
                  "Content-Type: application/octet-stream\r\n"
                  "\r\n",
                  accept_val);

    if (n1 > 0 && n2 > 0 && (size_t)n1 < sizeof(p1) && (size_t)n2 < sizeof(p2)) {
      /* Assemble a pcap file: global header + 2 records. */
      uint8_t pcap[8192];
      uint8_t *g = pcap;
      size_t off;

      /* pcap global header (little-endian magic a1b2c3d4) */
      put32(&g, 0xa1b2c3d4);
      put16(&g, 2);            /* version major */
      put16(&g, 4);            /* version minor */
      put32(&g, 0);            /* thiszone */
      put32(&g, 0);            /* sigfigs */
      put32(&g, 65535);        /* snaplen */
      put32(&g, 1);            /* LINKTYPE_ETHERNET */
      off = (size_t)(g - pcap);

      append_http_packet(pcap, &off, p1, (size_t)n1, 0, 1, 1000);
      append_http_packet(pcap, &off, p2, (size_t)n2, 0, 2, 2000);

      run_pcap_bytes(pcap, off);
    }
  }

  return 0;
}
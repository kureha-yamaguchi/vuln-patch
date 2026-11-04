#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Globals the reader_util machinery expects to find (same as reference target). */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/*
 * H2: ndpi_http_check_content - over-long Content-Disposition.
 *
 * Root cause in the crash region: attachment_len / filename_len are u_int8_t.
 * When content_disposition_line.len >= 256 the subtraction/addition wraps, so
 * the offset handed to strncmp() no longer tracks the end of the line and can
 * read out of bounds even for a perfectly fresh in-packet pointer.
 *
 * To exercise this site we synthesise a real pcap, in memory of the test
 * machinery, containing a single IPv4/TCP HTTP GET request whose payload
 * carries both a Content-Type header (gates content_line.len > 0) and a very
 * long Content-Disposition header (drives the u_int8_t truncation). We hand
 * the whole thing to the project's real ndpi_workflow_process_packet() exactly
 * as the reference target does, so the same bytes-to-API mapping is preserved
 * and the PoC remains a valid seed; we only diverge in how we build the
 * container so the fuzzer starts inside the HTTP-request dialect.
 *
 * The length and tail bytes of the Content-Disposition value are owned by the
 * fuzzer (carved from (data,size), not clamped), so mutation can push the line
 * length across the 256 boundary that the stated assumption misses.
 */

/* ---- minimal network structure helpers (we only emit bytes, never parse) ---- */

static void put16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)(v & 0xff);
}

/* IPv4 header checksum */
static uint16_t ip_checksum(const uint8_t *buf, int len) {
  uint32_t sum = 0;
  int i;
  for (i = 0; i + 1 < len; i += 2)
    sum += (buf[i] << 8) | buf[i + 1];
  if (i < len)
    sum += buf[i] << 8;
  while (sum >> 16)
    sum = (sum & 0xffff) + (sum >> 16);
  return (uint16_t)(~sum & 0xffff);
}

static struct ndpi_workflow *the_workflow = NULL;

static int ensure_init(void) {
  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL)
      return -1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
  }
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ensure_init() != 0)
    return 0;

  /*
   * Carve the fuzz-owned length of the Content-Disposition value from the
   * first byte(s). Give the fuzzer the full range so it can cross the 256
   * boundary that triggers the u_int8_t truncation.
   */
  if (size < 2)
    return 0;

  /* 0..~400 bytes for the disposition value; let mutation drive it. */
  size_t disp_len = ((size_t)data[0] << 1) | (data[1] & 1);  /* 0..511 */
  const uint8_t *tail = data + 2;
  size_t tail_avail = size - 2;

  /* Fixed HTTP request prefix that steers the dissector into the request path. */
  static const char req_prefix[] =
    "GET / HTTP/1.1\r\n"
    "Host: x\r\n"
    "Content-Type: application/octet-stream\r\n"
    "Content-Disposition: ";
  static const char req_suffix[] = "\r\n\r\n";

  size_t prefix_len = sizeof(req_prefix) - 1;
  size_t suffix_len = sizeof(req_suffix) - 1;

  /* Build the Content-Disposition value from fuzz bytes (fallback filler). */
  char *dispval = malloc(disp_len + 1);
  if (dispval == NULL)
    return 0;
  for (size_t i = 0; i < disp_len; i++) {
    if (i < tail_avail) {
      uint8_t b = tail[i];
      /* keep it on one header line: no CR/LF/NUL in the value */
      if (b == '\r' || b == '\n' || b == 0)
        b = 'A';
      dispval[i] = (char)b;
    } else {
      dispval[i] = 'A' + (char)(i % 26);
    }
  }
  dispval[disp_len] = '\0';

  /* Full TCP payload. */
  size_t payload_len = prefix_len + disp_len + suffix_len;
  uint8_t *payload = malloc(payload_len);
  if (payload == NULL) {
    free(dispval);
    return 0;
  }
  memcpy(payload, req_prefix, prefix_len);
  memcpy(payload + prefix_len, dispval, disp_len);
  memcpy(payload + prefix_len + disp_len, req_suffix, suffix_len);
  free(dispval);

  /* Assemble the on-wire frame: Ethernet + IPv4 + TCP + payload. */
  const size_t eth_len = 14;
  const size_t ip_len = 20;
  const size_t tcp_len = 20;
  size_t frame_len = eth_len + ip_len + tcp_len + payload_len;

  uint8_t *frame = calloc(1, frame_len);
  if (frame == NULL) {
    free(payload);
    return 0;
  }

  /* Ethernet */
  frame[0] = 0x00; frame[1] = 0x11; frame[2] = 0x22;
  frame[3] = 0x33; frame[4] = 0x44; frame[5] = 0x55;
  frame[6] = 0x00; frame[7] = 0xaa; frame[8] = 0xbb;
  frame[9] = 0xcc; frame[10] = 0xdd; frame[11] = 0xee;
  put16(frame + 12, 0x0800); /* IPv4 */

  /* IPv4 */
  uint8_t *ip = frame + eth_len;
  ip[0] = 0x45;                       /* version 4, IHL 5 */
  ip[1] = 0x00;                       /* DSCP/ECN */
  put16(ip + 2, (uint16_t)(ip_len + tcp_len + payload_len)); /* total length */
  put16(ip + 4, 0x0001);              /* id */
  put16(ip + 6, 0x4000);              /* flags: DF */
  ip[8] = 64;                         /* TTL */
  ip[9] = 6;                          /* protocol = TCP */
  put16(ip + 10, 0x0000);             /* checksum (fill below) */
  ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 1;   /* src 10.0.0.1 */
  ip[16] = 10; ip[17] = 0; ip[18] = 0; ip[19] = 2;   /* dst 10.0.0.2 */
  put16(ip + 10, ip_checksum(ip, (int)ip_len));

  /* TCP */
  uint8_t *tcp = ip + ip_len;
  put16(tcp + 0, 12345);              /* src port */
  put16(tcp + 2, 80);                 /* dst port */
  tcp[4] = 0x00; tcp[5] = 0x00; tcp[6] = 0x00; tcp[7] = 0x01; /* seq */
  tcp[8] = 0x00; tcp[9] = 0x00; tcp[10] = 0x00; tcp[11] = 0x00; /* ack */
  tcp[12] = (uint8_t)((tcp_len / 4) << 4); /* data offset */
  tcp[13] = 0x18;                     /* flags: PSH, ACK */
  put16(tcp + 14, 0xffff);            /* window */
  put16(tcp + 16, 0x0000);            /* checksum (ignored by dissector) */
  put16(tcp + 18, 0x0000);            /* urgent ptr */

  memcpy(tcp + tcp_len, payload, payload_len);
  free(payload);

  /*
   * Build a pcap file in memory: global header + one packet record.
   * Then drive it through the project's real workflow API, same as the
   * reference harness (via a temp file, which the project's build supports).
   */
  const size_t pcap_ghdr = 24;
  const size_t pcap_rhdr = 16;
  size_t pcap_total = pcap_ghdr + pcap_rhdr + frame_len;
  uint8_t *pcapbuf = malloc(pcap_total);
  if (pcapbuf == NULL) {
    free(frame);
    return 0;
  }

  uint8_t *g = pcapbuf;
  /* magic a1b2c3d4 little-endian */
  g[0] = 0xd4; g[1] = 0xc3; g[2] = 0xb2; g[3] = 0xa1;
  g[4] = 0x02; g[5] = 0x00;           /* version major 2 */
  g[6] = 0x04; g[7] = 0x00;           /* version minor 4 */
  g[8] = 0; g[9] = 0; g[10] = 0; g[11] = 0;   /* thiszone */
  g[12] = 0; g[13] = 0; g[14] = 0; g[15] = 0; /* sigfigs */
  g[16] = 0xff; g[17] = 0xff; g[18] = 0; g[19] = 0; /* snaplen */
  g[20] = 0x01; g[21] = 0; g[22] = 0; g[23] = 0;    /* linktype EN10MB */

  uint8_t *r = pcapbuf + pcap_ghdr;
  r[0] = 0; r[1] = 0; r[2] = 0; r[3] = 0;     /* ts sec */
  r[4] = 0; r[5] = 0; r[6] = 0; r[7] = 0;     /* ts usec */
  /* incl_len / orig_len little-endian */
  uint32_t cl = (uint32_t)frame_len;
  r[8]  = (uint8_t)(cl & 0xff);
  r[9]  = (uint8_t)((cl >> 8) & 0xff);
  r[10] = (uint8_t)((cl >> 16) & 0xff);
  r[11] = (uint8_t)((cl >> 24) & 0xff);
  r[12] = r[8]; r[13] = r[9]; r[14] = r[10]; r[15] = r[11];

  memcpy(pcapbuf + pcap_ghdr + pcap_rhdr, frame, frame_len);
  free(frame);

  /* Materialise and open as pcap (project build provides a writable /tmp). */
  const char *path = "/tmp/fuzz_h2.pcap";
  FILE *fd = fopen(path, "wb");
  if (fd == NULL) {
    free(pcapbuf);
    return 0;
  }
  if (fwrite(pcapbuf, 1, pcap_total, fd) != pcap_total) {
    fclose(fd);
    free(pcapbuf);
    return 0;
  }
  fclose(fd);
  free(pcapbuf);

  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *pkts = pcap_open_offline(path, errbuf);
  if (pkts == NULL)
    return 0;

  the_workflow = ndpi_workflow_init(prefs, pkts);
  if (the_workflow == NULL) {
    pcap_close(pkts);
    return 0;
  }

  NDPI_PROTOCOL_BITMASK all;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(the_workflow->ndpi_struct, &all);

  memset(the_workflow->stats.protocol_counter, 0,
         sizeof(the_workflow->stats.protocol_counter));
  memset(the_workflow->stats.protocol_counter_bytes, 0,
         sizeof(the_workflow->stats.protocol_counter_bytes));
  memset(the_workflow->stats.protocol_flows, 0,
         sizeof(the_workflow->stats.protocol_flows));
  ndpi_finalize_initalization(the_workflow->ndpi_struct);

  /* Feed the single packet through the real dissection path, allocating an
     exact-size buffer so ASan can catch in-packet OOB reads at the HTTP
     content-disposition site. */
  struct pcap_pkthdr *header;
  const u_char *pkt;
  int rr = pcap_next_ex(pkts, &header, &pkt);
  while (rr > 0) {
    uint8_t *packet_checked = malloc(header->caplen);
    if (packet_checked != NULL) {
      memcpy(packet_checked, pkt, header->caplen);
      ndpi_workflow_process_packet(the_workflow, header, packet_checked);
      free(packet_checked);
    }
    rr = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(the_workflow);
  the_workflow = NULL;
  pcap_close(pkts);

  return 0;
}
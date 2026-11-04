#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* globals required by reader_util.c, same as the reference harness */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/* ---- helpers to assemble a pcap in memory -------------------------------- */

static void w32le(uint8_t *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
static void w16le(uint8_t *p, uint16_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
}
static void w16be(uint8_t *p, uint16_t v) {
  p[0] = (v >> 8) & 0xff; p[1] = v & 0xff;
}

/*
 * Build one Ethernet/IPv4/TCP frame carrying `payload` and append it (with a
 * pcap record header) to *out (realloc'd). Returns new length.
 */
static size_t append_pkt(uint8_t **out, size_t off,
                         const uint8_t *payload, size_t payload_len,
                         uint16_t sport, uint16_t dport, uint32_t seq) {
  const size_t eth = 14, ip = 20, tcp = 20;
  size_t l4plus = tcp + payload_len;
  size_t l3plus = ip + l4plus;
  size_t frame = eth + l3plus;
  size_t rec = 16 + frame;

  uint8_t *buf = realloc(*out, off + rec);
  if (!buf) return off;
  *out = buf;
  uint8_t *p = buf + off;

  /* pcap record header (ts_sec, ts_usec, caplen, origlen) */
  w32le(p + 0, 1);            /* ts_sec */
  w32le(p + 4, 0);            /* ts_usec */
  w32le(p + 8, (uint32_t)frame);
  w32le(p + 12, (uint32_t)frame);
  uint8_t *f = p + 16;

  /* Ethernet */
  memset(f, 0xaa, 6);          /* dst mac */
  memset(f + 6, 0xbb, 6);      /* src mac */
  w16be(f + 12, 0x0800);       /* IPv4 */

  /* IPv4 */
  uint8_t *iph = f + eth;
  iph[0] = 0x45;               /* version 4, ihl 5 */
  iph[1] = 0x00;
  w16be(iph + 2, (uint16_t)l3plus);
  w16be(iph + 4, 0x0001);      /* id */
  w16be(iph + 6, 0x0000);      /* flags/frag */
  iph[8] = 64;                 /* ttl */
  iph[9] = 6;                  /* proto TCP */
  w16be(iph + 10, 0x0000);     /* checksum (ignored) */
  w32le(iph + 12, 0x0100000a); /* src 10.0.0.1 */
  w32le(iph + 16, 0x0200000a); /* dst 10.0.0.2 */

  /* TCP */
  uint8_t *th = iph + ip;
  w16be(th + 0, sport);
  w16be(th + 2, dport);
  w32le(th + 4, seq);          /* seq (endian not critical for dissection) */
  w32le(th + 8, 0);            /* ack */
  th[12] = (5 << 4);           /* data offset 5 words */
  th[13] = 0x18;               /* PSH|ACK */
  w16be(th + 14, 0xffff);      /* window */
  w16be(th + 16, 0x0000);      /* checksum */
  w16be(th + 18, 0x0000);      /* urg */

  /* payload */
  if (payload_len)
    memcpy(th + tcp, payload, payload_len);

  return off + rec;
}

/* ---- the harness --------------------------------------------------------- */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if (size < 4)
    return 0;

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL)
      return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
  }

  /*
   * H2: over-long Content-Disposition. attachment_len/filename_len are u_int8_t
   * in ndpi_http_check_content; a content_disposition_line.len of >=256 wraps,
   * so the strncmp offset is computed wrong. We build an HTTP GET request whose
   * Content-Disposition value length is controlled by the fuzzer (and allowed
   * to exceed 255), with a Content-Type present so content_line.len > 0 gates
   * the check.
   *
   * Carve a 16-bit "disposition value length" from the first two fuzz bytes,
   * unclamped (let libFuzzer explore the full range), then fill the value with
   * fuzz-owned bytes (the tail of `data`).
   */
  uint16_t disp_val_len = (uint16_t)(data[0] | (data[1] << 8));
  const uint8_t *tail = data + 2;
  size_t tail_len = size - 2;

  /* Clamp only to keep per-input work bounded, but still well past 255 so the
   * u_int8_t truncation path is exercised. */
  if (disp_val_len > 4096) disp_val_len = 4096;

  static const char req_head[] =
      "GET / HTTP/1.1\r\n"
      "Host: a\r\n"
      "Content-Type: application/octet-stream\r\n"
      "Content-Disposition: ";
  static const char crlfcrlf[] = "\r\n\r\n";

  size_t head_len = sizeof(req_head) - 1;
  size_t tailtxt_len = sizeof(crlfcrlf) - 1;
  size_t payload_len = head_len + disp_val_len + tailtxt_len;

  uint8_t *payload = malloc(payload_len);
  if (!payload)
    return 0;

  memcpy(payload, req_head, head_len);
  /* fill the Content-Disposition value with fuzz bytes (no CR/LF so it stays
   * one header line); map 0x0d/0x0a away. */
  for (uint16_t i = 0; i < disp_val_len; i++) {
    uint8_t c = tail_len ? tail[i % tail_len] : (uint8_t)('A' + (i & 31));
    if (c == '\r' || c == '\n' || c == 0)
      c = 'x';
    payload[head_len + i] = c;
  }
  memcpy(payload + head_len + disp_val_len, crlfcrlf, tailtxt_len);

  /* Build an in-memory pcap: global header + 1 packet, DLT_EN10MB (1). */
  uint8_t *pcap = malloc(24);
  if (!pcap) { free(payload); return 0; }
  w32le(pcap + 0, 0xa1b2c3d4);  /* magic */
  w16le(pcap + 4, 2);           /* major */
  w16le(pcap + 6, 4);           /* minor */
  w32le(pcap + 8, 0);           /* thiszone */
  w32le(pcap + 12, 0);          /* sigfigs */
  w32le(pcap + 16, 65535);      /* snaplen */
  w32le(pcap + 20, 1);          /* linktype EN10MB */
  size_t pcap_len = 24;

  pcap_len = append_pkt(&pcap, pcap_len, payload, payload_len,
                        0x1f90 /*8080*/, 0x0050 /*80*/, 1000);
  free(payload);

  /* Write to tmp file then open offline (matches the reference harness path). */
  FILE *fd = fopen("/tmp/fuzz.pcap", "wb");
  if (!fd) { free(pcap); return 0; }
  if (fwrite(pcap, 1, pcap_len, fd) != pcap_len) {
    fclose(fd);
    free(pcap);
    return 0;
  }
  fclose(fd);
  free(pcap);

  pcap_t *pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
  if (pkts == NULL)
    return 0;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) {
    pcap_close(pkts);
    return 0;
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

  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    uint8_t *packet_checked = malloc(header->caplen);
    if (!packet_checked)
      break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);

  return 0;
}
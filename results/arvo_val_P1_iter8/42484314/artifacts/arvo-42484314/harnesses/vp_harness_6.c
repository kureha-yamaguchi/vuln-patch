#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

/* globals the reader_util / reference harness expect */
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
    if (errno != ENOENT) return -1;
  }
  fd = fopen(name, "wb");
  if (fd == NULL) return -2;
  if (fwrite(Data, 1, Size, fd) != Size) { fclose(fd); return -3; }
  fclose(fd);
  return 0;
}

/* ------------------------------------------------------------------ */
/* Separate detection module used for the RTSP exploration route.     */
/* ------------------------------------------------------------------ */
static struct ndpi_detection_module_struct *rtsp_module = NULL;

static void ensure_rtsp_module(void) {
  if (rtsp_module == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    rtsp_module = ndpi_init_detection_module(ndpi_no_prefs);
    if (rtsp_module == NULL) return;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(rtsp_module, &all);
    ndpi_finalize_initalization(rtsp_module);
  }
}

/* Build a minimal IPv4 + TCP packet carrying `payload`.
   Returns total length, writes into out (must be large enough). */
static unsigned short build_tcp_packet(uint8_t *out, size_t out_cap,
                                       const uint8_t *payload, size_t payload_len,
                                       uint16_t sport, uint16_t dport,
                                       int from_server) {
  size_t ip_hdr = 20, tcp_hdr = 20;
  size_t total = ip_hdr + tcp_hdr + payload_len;
  if (total > out_cap) return 0;
  if (total > 0xFFFF) return 0;

  memset(out, 0, ip_hdr + tcp_hdr);

  /* IPv4 header */
  out[0] = 0x45;                       /* version 4, ihl 5 */
  out[1] = 0x00;
  out[2] = (uint8_t)((total >> 8) & 0xFF);
  out[3] = (uint8_t)(total & 0xFF);
  out[4] = 0x00; out[5] = 0x01;        /* id */
  out[6] = 0x40; out[7] = 0x00;        /* flags/frag */
  out[8] = 0x40;                       /* ttl */
  out[9] = 0x06;                       /* protocol TCP */
  out[10] = 0x00; out[11] = 0x00;      /* checksum (ignored) */
  /* src ip */
  if (from_server) {
    out[12] = 10; out[13] = 0; out[14] = 0; out[15] = 2;
    out[16] = 10; out[17] = 0; out[18] = 0; out[19] = 1;
  } else {
    out[12] = 10; out[13] = 0; out[14] = 0; out[15] = 1;
    out[16] = 10; out[17] = 0; out[18] = 0; out[19] = 2;
  }

  /* TCP header */
  uint8_t *tcp = out + ip_hdr;
  tcp[0] = (uint8_t)((sport >> 8) & 0xFF);
  tcp[1] = (uint8_t)(sport & 0xFF);
  tcp[2] = (uint8_t)((dport >> 8) & 0xFF);
  tcp[3] = (uint8_t)(dport & 0xFF);
  tcp[4] = 0; tcp[5] = 0; tcp[6] = 0; tcp[7] = 1;  /* seq */
  tcp[8] = 0; tcp[9] = 0; tcp[10] = 0; tcp[11] = 0; /* ack */
  tcp[12] = 0x50;                      /* data offset 5 (20 bytes) */
  tcp[13] = 0x18;                      /* PSH + ACK */
  tcp[14] = 0xFF; tcp[15] = 0xFF;      /* window */

  if (payload_len > 0)
    memcpy(out + ip_hdr + tcp_hdr, payload, payload_len);

  return (unsigned short)total;
}

/* Explore the RTSP accept-line route (H4): drive a synthetic RTSP
   DESCRIBE flow with an Accept header through the real detection API,
   then replay fuzz-controlled extra packets so the extra-packet
   re-entry path (ndpi_search_http_tcp_again) executes over possibly
   stale content line pointers. */
static void explore_rtsp(const uint8_t *data, size_t size) {
  ensure_rtsp_module();
  if (rtsp_module == NULL) return;

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) return;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src = ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  if (src == NULL || dst == NULL) {
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    ndpi_flow_free(flow);
    return;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  uint8_t pktbuf[2048];
  u_int64_t tick = 1;

  /* ---- packet 1: RTSP request with Accept header -------------- */
  /* Let the fuzzer own the method token and header text by splicing
     some fuzz bytes into the request, but keep the RTSP structure so
     the dialect branch is taken. */
  char req[600];
  size_t nmeth = 0;
  char meth[16];
  /* carve a method prefix from fuzz bytes (printable-ish), default DESCRIBE */
  if (size >= 4) {
    for (size_t i = 0; i < 8 && i < size; i++) {
      unsigned char c = data[i];
      if (c >= 'A' && c <= 'Z') meth[nmeth++] = (char)c;
    }
  }
  int rl;
  if (nmeth > 0) {
    meth[nmeth] = '\0';
    rl = snprintf(req, sizeof(req),
                  "%s rtsp://127.0.0.1/stream RTSP/1.0\r\n"
                  "CSeq: 1\r\n"
                  "Accept: application/sdp\r\n"
                  "Content-Type: application/octet-stream\r\n"
                  "Content-Disposition: attachment; filename=\"x.exe\"\r\n"
                  "\r\n", meth);
  } else {
    rl = snprintf(req, sizeof(req),
                  "DESCRIBE rtsp://127.0.0.1/stream RTSP/1.0\r\n"
                  "CSeq: 1\r\n"
                  "Accept: application/sdp\r\n"
                  "Content-Type: application/octet-stream\r\n"
                  "Content-Disposition: attachment; filename=\"x.exe\"\r\n"
                  "\r\n");
  }
  if (rl <= 0) rl = 0;

  unsigned short plen = build_tcp_packet(pktbuf, sizeof(pktbuf),
                                         (const uint8_t *)req, (size_t)rl,
                                         40000, 554, 0);
  if (plen >= 20)
    ndpi_detection_process_packet(rtsp_module, flow, pktbuf, plen, tick++, src, dst);

  /* ---- subsequent packets: fuzz-controlled payloads, replayed on
     the same flow so extra-packet re-entry runs over the cached
     content line pointers. The fuzzer owns these bytes entirely. --- */
  size_t off = 0;
  for (int k = 0; k < 6 && off < size; k++) {
    size_t chunk = size - off;
    if (chunk > 512) chunk = 512;

    /* Alternate direction: responses from port 554 exercise the
       HTTP/RTSP response branch and content-type handling. */
    int from_server = (k & 1);
    uint16_t sport = from_server ? 554 : 40000;
    uint16_t dport = from_server ? 40000 : 554;

    plen = build_tcp_packet(pktbuf, sizeof(pktbuf),
                            data + off, chunk, sport, dport, from_server);
    if (plen >= 20)
      ndpi_detection_process_packet(rtsp_module, flow, pktbuf, plen, tick++, src, dst);

    off += chunk ? chunk : 1;
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_flow_free(flow);
}

/* ------------------------------------------------------------------ */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /* -------- NEW ROUTE: RTSP accept-line exploration (H4) -------- */
  explore_rtsp(data, size);

  /* -------- ANCHOR: keep the reference harness mapping exactly --- */
  if (bufferToFile("/tmp/fuzz.pcap", data, size) != 0)
    return 0;

  pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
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

  r = pcap_next_ex(pkts, &header, &pkt);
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

  return 0;
}
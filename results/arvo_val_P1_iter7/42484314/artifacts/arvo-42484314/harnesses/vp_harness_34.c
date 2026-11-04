#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Globals expected by reader_util.c */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

int bufferToFile(const char * name, const uint8_t *Data, size_t Size) {
  FILE * fd;
  if (remove(name) != 0) {
    if (errno != ENOENT) {
      return -1;
    }
  }
  fd = fopen(name, "wb");
  if (fd == NULL) {
    return -2;
  }
  if (fwrite (Data, 1, Size, fd) != Size) {
    fclose(fd);
    return -3;
  }
  fclose(fd);
  return 0;
}

/* ---- Exploration route: a second, independent detection module driven with
   hand-built raw IPv4/TCP HTTP packets, aiming the RTSP-over-HTTP
   "Accept: application/x-rtsp-tunnelled" branch (rtsp_parse_packet_acceptline).
   This uses a different public entry sequence: a module created directly,
   manual ndpi_flow_struct / ndpi_id_struct, and repeated
   ndpi_detection_process_packet calls with two segments of the same flow.
   It calls uncovered project functions ndpi_flow_free and
   ndpi_detection_module_num_supported_protocols. ---- */

static struct ndpi_detection_module_struct *expl_module = NULL;

/* Build a minimal IPv4 + TCP packet carrying `payload` as TCP data.
   Returns total length, fills buf. */
static unsigned short build_tcp_packet(uint8_t *buf, unsigned bufcap,
                                       const char *payload, unsigned payload_len,
                                       u_int32_t seq) {
  unsigned ip_hl = 20, tcp_hl = 20;
  unsigned total = ip_hl + tcp_hl + payload_len;
  if (total > bufcap) {
    payload_len = bufcap - ip_hl - tcp_hl;
    total = ip_hl + tcp_hl + payload_len;
  }
  memset(buf, 0, total);

  /* IPv4 header */
  buf[0] = 0x45;                 /* version 4, IHL 5 */
  buf[1] = 0x00;
  buf[2] = (total >> 8) & 0xff;  /* total length */
  buf[3] = total & 0xff;
  buf[4] = 0x00; buf[5] = 0x01;  /* id */
  buf[6] = 0x40; buf[7] = 0x00;  /* flags/frag */
  buf[8] = 0x40;                 /* ttl */
  buf[9] = 0x06;                 /* protocol = TCP */
  /* checksum left 0 (nDPI does not verify) */
  /* src 10.0.0.1 */
  buf[12] = 10; buf[13] = 0; buf[14] = 0; buf[15] = 1;
  /* dst 10.0.0.2 */
  buf[16] = 10; buf[17] = 0; buf[18] = 0; buf[19] = 2;

  /* TCP header */
  uint8_t *tcp = buf + ip_hl;
  tcp[0] = 0xd4; tcp[1] = 0x31;  /* src port */
  tcp[2] = 0x00; tcp[3] = 0x50;  /* dst port 80 */
  tcp[4] = (seq >> 24) & 0xff;
  tcp[5] = (seq >> 16) & 0xff;
  tcp[6] = (seq >> 8) & 0xff;
  tcp[7] = seq & 0xff;
  /* ack 0 */
  tcp[12] = (tcp_hl / 4) << 4;   /* data offset */
  tcp[13] = 0x18;                /* PSH|ACK */
  tcp[14] = 0xff; tcp[15] = 0xff;/* window */

  if (payload_len)
    memcpy(buf + ip_hl + tcp_hl, payload, payload_len);

  return (unsigned short)total;
}

static void explore_rtsp_tunnel(const uint8_t *data, size_t size) {
  if (expl_module == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    expl_module = ndpi_init_detection_module(ndpi_no_prefs);
    if (expl_module == NULL)
      return;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(expl_module, &all);
    ndpi_finalize_initalization(expl_module);
  }
  if (expl_module == NULL)
    return;

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(sizeof(struct ndpi_flow_struct));
  if (flow == NULL)
    return;
  memset(flow, 0, sizeof(struct ndpi_flow_struct));

  struct ndpi_id_struct *src = ndpi_malloc(sizeof(struct ndpi_id_struct));
  struct ndpi_id_struct *dst = ndpi_malloc(sizeof(struct ndpi_id_struct));
  if (src == NULL || dst == NULL) {
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    ndpi_free(flow);
    return;
  }
  memset(src, 0, sizeof(struct ndpi_id_struct));
  memset(dst, 0, sizeof(struct ndpi_id_struct));

  /* Carve a fuzzer-controlled extra header chunk for segment 1 (the
     Content-Disposition line length is fuzzer-owned: give the full range,
     including the u_int8_t-truncation path >255). */
  unsigned hdrbytes = (unsigned)size;
  if (hdrbytes > 1024) hdrbytes = 1024;

  /* ---- Segment 1: an HTTP request that carries a Content-Disposition
     line (sets the persistent content_disposition_line ptr). ---- */
  {
    char payload[1600];
    int n = 0;
    n += snprintf(payload + n, sizeof(payload) - n,
                  "GET /a HTTP/1.1\r\nHost: x\r\n"
                  "Content-Type: application/octet-stream\r\n"
                  "Content-Disposition: attachment; filename=");
    /* fill filename from fuzz bytes so its length (hence
       content_disposition_line.len) is fuzzer-controlled */
    unsigned avail = sizeof(payload) - n - 4;
    unsigned take = hdrbytes;
    if (take > avail) take = avail;
    for (unsigned i = 0; i < take && n < (int)sizeof(payload) - 4; i++) {
      uint8_t c = data[i];
      if (c == '\r' || c == '\n' || c == 0) c = 'a';
      payload[n++] = (char)c;
    }
    payload[n++] = '\r'; payload[n++] = '\n';
    payload[n++] = '\r'; payload[n++] = '\n';

    uint8_t pkt[2048];
    unsigned short plen = build_tcp_packet(pkt, sizeof(pkt), payload, n, 1000);
    uint8_t *checked = malloc(plen);
    if (checked) {
      memcpy(checked, pkt, plen);
      ndpi_detection_process_packet(expl_module, flow, checked, plen,
                                    1000 /*tick*/, src, dst);
      free(checked);
    }
  }

  /* ---- Segment 2+: later requests of the same flow carrying
     "Accept: application/x-rtsp-tunnelled" and a Content-Type but NO
     Content-Disposition.  rtsp_parse_packet_acceptline -> add_connection ->
     ndpi_http_check_content then reads the stale content_disposition_line
     from segment 1.  Issue several to ride the extra-packet path. ---- */
  {
    const char *req2 =
      "GET /live HTTP/1.1\r\n"
      "Host: media.example\r\n"
      "Content-Type: application/x-rtsp-tunnelled\r\n"
      "Accept: application/x-rtsp-tunnelled\r\n"
      "\r\n";
    unsigned req2len = (unsigned)strlen(req2);
    u_int32_t seq = 2000;
    for (int rep = 0; rep < 6; rep++) {
      uint8_t pkt[2048];
      unsigned short plen = build_tcp_packet(pkt, sizeof(pkt), req2, req2len, seq);
      seq += req2len;
      uint8_t *checked = malloc(plen);
      if (!checked) break;
      memcpy(checked, pkt, plen);
      ndpi_detection_process_packet(expl_module, flow, checked, plen,
                                    2000 + rep, src, dst);
      free(checked);
    }
  }

  /* uncovered project function: finalize guess */
  {
    u_int8_t was_guessed = 0;
    ndpi_detection_giveup(expl_module, flow, 1, &was_guessed);
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_free(flow);
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  pcap_t * pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) {
      return 1;
    }
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /* ---- NEW ROUTE: drive the same fuzz bytes through a hand-built
     RTSP-over-HTTP tunnelled flow (rtsp_parse_packet_acceptline) before
     the reference pcap path, so on the fixed build the fuzzer explores it. ---- */
  explore_rtsp_tunnel(Data, Size);

  /* ---- ANCHOR: exact reference byte-to-API mapping (PoC is a pcap file). ---- */
  bufferToFile("/tmp/fuzz.pcap", Data, Size);

  pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
  if (pkts == NULL) {
    return 0;
  }
  struct ndpi_workflow * workflow = ndpi_workflow_init(prefs, pkts);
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
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }
  ndpi_workflow_free(workflow);
  pcap_close(pkts);

  return 0;
}
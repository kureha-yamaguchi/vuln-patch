#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "reader_util.h"
#include "ndpi_api.h"
#include <pcap/pcap.h>

/* Globals the reader_util.c expects to find (same as reference harness). */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/* local helper, renamed so it does not collide with the project's extern decl */
static int write_buffer_to_file(const char *name, const uint8_t *Data, size_t Size) {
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

/* ---------------------------------------------------------------------------
 * H1: check_content_type_and_change_protocol (HTTP response-first flow).
 *
 * Root cause under test: packet->content_disposition_line keeps pointing into
 * an earlier packet's (freed) buffer because the reset path never clears it.
 * We build a 2-packet TCP flow in a pcap:
 *   packet 1: an HTTP request that carries "Content-Disposition: attachment;..."
 *             (len > sizeof("attachment; filename")) -> sets the stale pointer.
 *   packet 2: an "HTTP/1.1 200 OK" response with a Content-Type line and NO
 *             Content-Disposition -> reaches the response branch
 *             check_content_type_and_change_protocol ->
 *             ndpi_int_http_add_connection -> ndpi_http_check_content, which
 *             reads the stale content_disposition_line pointer.
 *
 * The fuzzer owns the header lines and the lengths of Content-Disposition and
 * Content-Type; everything else is fixed scaffold to pin the flow into the
 * right dialect.
 * ------------------------------------------------------------------------- */

/* pcap-on-disk little-endian global header */
static const uint8_t PCAP_GHDR[24] = {
  0xd4, 0xc3, 0xb2, 0xa1, /* magic (le, microsec) */
  0x02, 0x00, 0x04, 0x00, /* version 2.4 */
  0x00, 0x00, 0x00, 0x00, /* thiszone */
  0x00, 0x00, 0x00, 0x00, /* sigfigs */
  0x00, 0x00, 0x04, 0x00, /* snaplen 262144 */
  0x01, 0x00, 0x00, 0x00  /* linktype = DLT_EN10MB */
};

/* Append one pcap record (record header + Ethernet + IPv4 + TCP + payload). */
static size_t append_tcp_record(uint8_t *out, size_t off,
                                uint32_t ts_sec,
                                uint32_t seq,
                                const uint8_t *payload, uint16_t plen) {
  const uint16_t eth_len = 14;
  const uint16_t ip_len  = 20;
  const uint16_t tcp_len = 20;
  uint16_t ip_total = ip_len + tcp_len + plen;
  uint16_t caplen   = eth_len + ip_total;

  /* pcap record header (16 bytes, little-endian) */
  out[off+0] = (uint8_t)(ts_sec & 0xff);
  out[off+1] = (uint8_t)((ts_sec >> 8) & 0xff);
  out[off+2] = (uint8_t)((ts_sec >> 16) & 0xff);
  out[off+3] = (uint8_t)((ts_sec >> 24) & 0xff);
  out[off+4] = out[off+5] = out[off+6] = out[off+7] = 0; /* ts_usec */
  out[off+8]  = (uint8_t)(caplen & 0xff);
  out[off+9]  = (uint8_t)((caplen >> 8) & 0xff);
  out[off+10] = 0; out[off+11] = 0;
  out[off+12] = (uint8_t)(caplen & 0xff);   /* origlen */
  out[off+13] = (uint8_t)((caplen >> 8) & 0xff);
  out[off+14] = 0; out[off+15] = 0;
  off += 16;

  /* Ethernet header: dst, src, ethertype IPv4 */
  memset(&out[off], 0x11, 6);      /* dst mac */
  memset(&out[off+6], 0x22, 6);    /* src mac */
  out[off+12] = 0x08; out[off+13] = 0x00; /* IPv4 */
  off += eth_len;

  /* IPv4 header */
  out[off+0] = 0x45;               /* version 4, IHL 5 */
  out[off+1] = 0x00;               /* tos */
  out[off+2] = (uint8_t)((ip_total >> 8) & 0xff);
  out[off+3] = (uint8_t)(ip_total & 0xff);
  out[off+4] = 0x00; out[off+5] = 0x01; /* id */
  out[off+6] = 0x40; out[off+7] = 0x00; /* flags: DF */
  out[off+8] = 0x40;               /* ttl */
  out[off+9] = 0x06;               /* protocol = TCP */
  out[off+10] = 0x00; out[off+11] = 0x00; /* checksum (ignored) */
  out[off+12] = 10;  out[off+13] = 0; out[off+14] = 0; out[off+15] = 1; /* src 10.0.0.1 */
  out[off+16] = 10;  out[off+17] = 0; out[off+18] = 0; out[off+19] = 2; /* dst 10.0.0.2 */
  off += ip_len;

  /* TCP header */
  out[off+0] = 0x00; out[off+1] = 0x50; /* src port 80  */
  out[off+2] = 0xd4; out[off+3] = 0x31; /* dst port      */
  out[off+4] = (uint8_t)((seq >> 24) & 0xff);
  out[off+5] = (uint8_t)((seq >> 16) & 0xff);
  out[off+6] = (uint8_t)((seq >> 8) & 0xff);
  out[off+7] = (uint8_t)(seq & 0xff);
  out[off+8] = 0x00; out[off+9] = 0x00; out[off+10] = 0x00; out[off+11] = 0x01; /* ack */
  out[off+12] = 0x50;              /* data offset 5 */
  out[off+13] = 0x18;              /* flags PSH+ACK */
  out[off+14] = 0xff; out[off+15] = 0xff; /* window */
  out[off+16] = 0x00; out[off+17] = 0x00; /* checksum (ignored) */
  out[off+18] = 0x00; out[off+19] = 0x00; /* urg */
  off += tcp_len;

  if (plen) {
    memcpy(&out[off], payload, plen);
    off += plen;
  }
  return off;
}

static void ensure_prefs(void) {
  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) return;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Need a little input to carve the header lines from. */
  if (size < 8)
    return 0;

  ensure_prefs();
  if (prefs == NULL)
    return 0;

  /*
   * Carve two length-controlled fields directly from the fuzz bytes, giving
   * libFuzzer the whole range so the u_int8_t truncation path (len >= 256) and
   * stale-pointer path are both reachable:
   *   cd_extra : how many filename bytes follow "attachment; filename="
   *   ct_extra : how many bytes follow the Content-Type prefix in pkt2
   */
  size_t cd_extra = ((size_t)data[0] | ((size_t)data[1] << 8)) & 0x3ff; /* up to 1023 */
  size_t ct_extra = ((size_t)data[2] | ((size_t)data[3] << 8)) & 0x1ff; /* up to 511  */

  const uint8_t *tail = data + 4;
  size_t tail_len = size - 4;

  /* --- Build packet 1 payload: HTTP request with Content-Disposition ------ */
  static const char req_prefix[] =
    "GET /download HTTP/1.1\r\n"
    "Host: fuzz.example\r\n"
    "Content-Type: text/plain\r\n"
    "Content-Disposition: attachment; filename=";

  /* clamp cd_extra against available tail bytes */
  size_t cd_use = cd_extra;
  if (cd_use > tail_len) cd_use = tail_len;

  size_t p1_cap = sizeof(req_prefix) + cd_use + 8;
  uint8_t *p1 = malloc(p1_cap);
  if (!p1) return 0;
  size_t p1_len = 0;
  memcpy(p1, req_prefix, sizeof(req_prefix) - 1);
  p1_len = sizeof(req_prefix) - 1;
  for (size_t i = 0; i < cd_use; i++) {
    uint8_t c = tail[i];
    /* keep header line parseable: avoid embedded CR/LF/NUL */
    if (c == '\r' || c == '\n' || c == '\0') c = 'A';
    p1[p1_len++] = c;
  }
  p1[p1_len++] = '\r'; p1[p1_len++] = '\n';
  p1[p1_len++] = '\r'; p1[p1_len++] = '\n';

  /* --- Build packet 2 payload: HTTP response, Content-Type, no Disposition - */
  static const char resp_prefix[] =
    "HTTP/1.1 200 OK\r\n"
    "Server: fuzz\r\n"
    "Content-Type: application/";

  size_t ct_off = 0;
  if (cd_use < tail_len) ct_off = cd_use;
  size_t ct_avail = tail_len - ct_off;
  size_t ct_use = ct_extra;
  if (ct_use > ct_avail) ct_use = ct_avail;

  size_t p2_cap = sizeof(resp_prefix) + ct_use + 8;
  uint8_t *p2 = malloc(p2_cap);
  if (!p2) { free(p1); return 0; }
  size_t p2_len = 0;
  memcpy(p2, resp_prefix, sizeof(resp_prefix) - 1);
  p2_len = sizeof(resp_prefix) - 1;
  for (size_t i = 0; i < ct_use; i++) {
    uint8_t c = tail[ct_off + i];
    if (c == '\r' || c == '\n' || c == '\0') c = 'x';
    p2[p2_len++] = c;
  }
  p2[p2_len++] = '\r'; p2[p2_len++] = '\n';
  p2[p2_len++] = '\r'; p2[p2_len++] = '\n';

  if (p1_len > 0xffff - 100) p1_len = 0xffff - 100;
  if (p2_len > 0xffff - 100) p2_len = 0xffff - 100;

  /* --- Assemble the pcap buffer ------------------------------------------- */
  size_t rec_overhead = 16 + 14 + 20 + 20;
  size_t total = sizeof(PCAP_GHDR)
               + rec_overhead + p1_len
               + rec_overhead + p2_len;
  uint8_t *pcapbuf = malloc(total);
  if (!pcapbuf) { free(p1); free(p2); return 0; }

  size_t off = 0;
  memcpy(pcapbuf, PCAP_GHDR, sizeof(PCAP_GHDR));
  off = sizeof(PCAP_GHDR);

  /* packet 1: request, seq 1 */
  off = append_tcp_record(pcapbuf, off, 1, 1, p1, (uint16_t)p1_len);
  /* packet 2: response, seq follows (same 5-tuple) */
  off = append_tcp_record(pcapbuf, off, 2, 1u + (uint32_t)p1_len, p2, (uint16_t)p2_len);

  free(p1);
  free(p2);

  /* --- Hand it to the reader workflow ------------------------------------- */
  if (write_buffer_to_file("/tmp/fuzz.pcap", pcapbuf, off) != 0) {
    free(pcapbuf);
    return 0;
  }
  free(pcapbuf);

  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
  if (pkts == NULL)
    return 0;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) {
    pcap_close(pkts);
    return 0;
  }

  NDPI_PROTOCOL_BITMASK all;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);
  memset(workflow->stats.protocol_counter, 0,
         sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0,
         sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0,
         sizeof(workflow->stats.protocol_flows));
  ndpi_finalize_initalization(workflow->ndpi_struct);

  struct pcap_pkthdr *header;
  const u_char *pkt;
  int r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    /* exact-size copy so ASAN catches OOB reads past the packet */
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
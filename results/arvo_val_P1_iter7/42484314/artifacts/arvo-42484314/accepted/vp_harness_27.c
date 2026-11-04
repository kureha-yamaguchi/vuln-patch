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

/*
 * EXPLORATION (H2): build an in-memory HTTP GET packet whose Content-Disposition
 * value is over-long (>255), carved from fuzz bytes, and drive it directly
 * through ndpi_detection_process_packet. This exercises the u_int8_t
 * attachment_len/filename_len truncation path inside ndpi_http_check_content,
 * a sibling of the recorded stale-pointer UAF.
 *
 * Returns number of bytes written into out (<= cap), or 0 on failure.
 */
static int build_http_cd_packet(uint8_t *out, size_t cap,
                                const uint8_t *data, size_t size) {
  /* IPv4 header (20) + TCP header (20) + payload */
  const char *req_head =
    "GET / HTTP/1.1\r\n"
    "Host: x\r\n"
    "Content-Type: application/octet-stream\r\n"
    "Content-Disposition: attachment; filename=";

  size_t head_len = strlen(req_head);

  /* carve a tail length from the fuzz bytes; let the fuzzer own it fully */
  size_t tail_len = 0;
  if (size >= 2) {
    tail_len = ((size_t)data[0] << 8) | (size_t)data[1];
  }
  /* bias toward the over-long (>255) range while leaving the fuzzer control */
  if (tail_len < 260) tail_len += 260;

  const uint8_t *tail_src = (size > 2) ? (data + 2) : data;
  size_t tail_src_len = (size > 2) ? (size - 2) : 0;

  /* reserve room for \r\n\r\n terminator */
  size_t crlf_len = 4;

  size_t avail_payload = cap - 40; /* ip + tcp headers */
  if (head_len + crlf_len + 8 >= avail_payload) return 0;

  size_t max_tail = avail_payload - head_len - crlf_len;
  if (tail_len > max_tail) tail_len = max_tail;

  /* assemble payload */
  size_t payload_len = head_len + tail_len + crlf_len;
  uint8_t *payload = out + 40;

  memcpy(payload, req_head, head_len);
  for (size_t i = 0; i < tail_len; i++) {
    uint8_t b;
    if (tail_src_len > 0) {
      b = tail_src[i % tail_src_len];
    } else {
      b = (uint8_t)('A' + (i % 26));
    }
    /* avoid embedding CR/LF so the line stays a single header */
    if (b == '\r' || b == '\n' || b == 0) b = 'A';
    payload[head_len + i] = b;
  }
  memcpy(payload + head_len + tail_len, "\r\n\r\n", 4);

  size_t total = 40 + payload_len;
  if (total > cap) return 0;

  /* ---- IPv4 header ---- */
  uint8_t *ip = out;
  memset(ip, 0, 20);
  ip[0] = 0x45;                 /* version 4, IHL 5 */
  ip[1] = 0x00;                 /* tos */
  ip[2] = (uint8_t)((total >> 8) & 0xff);
  ip[3] = (uint8_t)(total & 0xff);
  ip[4] = 0x00; ip[5] = 0x01;   /* id */
  ip[6] = 0x40; ip[7] = 0x00;   /* flags/frag: don't fragment */
  ip[8] = 0x40;                 /* ttl */
  ip[9] = 0x06;                 /* protocol = TCP */
  ip[10] = 0x00; ip[11] = 0x00; /* checksum (ignored) */
  ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 1;   /* src */
  ip[16] = 10; ip[17] = 0; ip[18] = 0; ip[19] = 2;   /* dst */

  /* ---- TCP header ---- */
  uint8_t *tcp = out + 20;
  memset(tcp, 0, 20);
  tcp[0] = 0x00; tcp[1] = 50;   /* src port 50 */
  tcp[2] = 0x00; tcp[3] = 80;   /* dst port 80 */
  tcp[4] = 0x00; tcp[5] = 0x00; tcp[6] = 0x00; tcp[7] = 0x01; /* seq */
  tcp[8] = 0x00; tcp[9] = 0x00; tcp[10] = 0x00; tcp[11] = 0x00; /* ack */
  tcp[12] = 0x50;               /* data offset 5 */
  tcp[13] = 0x18;               /* flags PSH+ACK */
  tcp[14] = 0xff; tcp[15] = 0xff; /* window */

  return (int)total;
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

  /* ---------- EXPLORATION ROUTE (H2) ----------
   * Run first, before the anchored replay, so that on the FIXED build
   * (where the recorded crash is gone) this new route is still explored.
   * Drive a synthesized over-long Content-Disposition packet directly
   * through ndpi_detection_process_packet.
   */
  {
    struct ndpi_detection_module_struct *module = ndpi_init_detection_module(prefs);
    if (module != NULL) {
      NDPI_BITMASK_SET_ALL(all);
      ndpi_set_protocol_detection_bitmask2(module, &all);
      ndpi_finalize_initalization(module);

      static uint8_t pktbuf[4096];
      int plen = build_http_cd_packet(pktbuf, sizeof(pktbuf), Data, Size);
      if (plen > 0) {
        struct ndpi_flow_struct *flow =
          (struct ndpi_flow_struct *) ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
        struct ndpi_id_struct *src =
          (struct ndpi_id_struct *) ndpi_malloc(SIZEOF_ID_STRUCT);
        struct ndpi_id_struct *dst =
          (struct ndpi_id_struct *) ndpi_malloc(SIZEOF_ID_STRUCT);
        if (flow && src && dst) {
          memset(flow, 0, SIZEOF_FLOW_STRUCT);
          memset(src, 0, SIZEOF_ID_STRUCT);
          memset(dst, 0, SIZEOF_ID_STRUCT);

          /* Feed the same packet several times to drive the flow through
           * detection and into the extra-packet (http_tcp_again) path,
           * where ndpi_int_http_add_connection -> ndpi_http_check_content
           * runs with the over-long Content-Disposition line. */
          for (int i = 0; i < 6; i++) {
            ndpi_detection_process_packet(module, flow,
                                          pktbuf, (unsigned short)plen,
                                          (u_int64_t)(i + 1) * 1000,
                                          src, dst);
          }
        }
        if (flow) ndpi_free(flow);
        if (src)  ndpi_free(src);
        if (dst)  ndpi_free(dst);
      }
      ndpi_exit_detection_module(module);
    }
  }

  /* ---------- ANCHOR ROUTE: exact reference byte-to-API mapping ----------
   * This replays the recorded PoC pcap unchanged so the seed still triggers.
   */
  if (bufferToFile("/tmp/fuzz.pcap", Data, Size) != 0)
    return 0;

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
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
 * H3 route: RTSP-over-HTTP tunnelling via the Accept header branch.
 *
 * Strategy:
 *  1. Drive the recorded PoC through the project's real pcap reader
 *     EXACTLY as the reference harness does (same byte-to-API mapping),
 *     so the recorded crash seed still exercises the flow machinery and
 *     HTTP state is populated / detected.
 *  2. Then, re-enter the SAME ndpi_struct with a freshly-built in-memory
 *     IPv4/TCP packet that carries an HTTP request whose headers include
 *     "Accept: application/x-rtsp-tunnelled" plus a Content-Type line but
 *     NO Content-Disposition.  We feed this directly through the public
 *     ndpi_detection_process_packet() on a flow that already has the
 *     check_extra_packets / extra_packets_func state set, so execution
 *     flows ndpi_process_extra_packet -> ndpi_search_http_tcp_again ->
 *     ndpi_check_http_tcp, and the accept-line handling
 *     (rtsp_parse_packet_acceptline) runs ndpi_int_http_add_connection
 *     -> ndpi_http_check_content with whatever stale line state remained.
 *
 *  This opens a route that drives fresh in-memory packets through
 *  ndpi_detection_process_packet on a long-lived flow/id triple that we
 *  own here, distinct from the reader's own per-packet buffers.
 */

/* Build a minimal Ethernet-less raw IPv4+TCP packet with given payload. */
static int build_ipv4_tcp(uint8_t *out, size_t outcap,
                          const uint8_t *payload, size_t payload_len,
                          uint32_t seq, uint16_t sport, uint16_t dport) {
  size_t iphlen = 20, tcphlen = 20;
  size_t total = iphlen + tcphlen + payload_len;
  if (total > outcap || total > 0xFFFF) return -1;
  memset(out, 0, total);

  /* IPv4 header */
  out[0] = 0x45;                         /* version 4, ihl 5 */
  out[1] = 0x00;
  out[2] = (uint8_t)((total >> 8) & 0xFF);
  out[3] = (uint8_t)(total & 0xFF);
  out[4] = 0x00; out[5] = 0x01;          /* id */
  out[6] = 0x40; out[7] = 0x00;          /* flags/frag */
  out[8] = 0x40;                         /* ttl */
  out[9] = 0x06;                         /* protocol TCP */
  /* checksum left 0 (not validated by dissector path) */
  out[12] = 10; out[13] = 0; out[14] = 0; out[15] = 1;   /* src 10.0.0.1 */
  out[16] = 10; out[17] = 0; out[18] = 0; out[19] = 2;   /* dst 10.0.0.2 */

  /* TCP header at offset 20 */
  uint8_t *t = out + iphlen;
  t[0] = (uint8_t)((sport >> 8) & 0xFF);
  t[1] = (uint8_t)(sport & 0xFF);
  t[2] = (uint8_t)((dport >> 8) & 0xFF);
  t[3] = (uint8_t)(dport & 0xFF);
  t[4] = (uint8_t)((seq >> 24) & 0xFF);
  t[5] = (uint8_t)((seq >> 16) & 0xFF);
  t[6] = (uint8_t)((seq >> 8) & 0xFF);
  t[7] = (uint8_t)(seq & 0xFF);
  /* ack 0 */
  t[12] = (uint8_t)((tcphlen / 4) << 4); /* data offset */
  t[13] = 0x18;                          /* PSH|ACK */
  t[14] = 0xFF; t[15] = 0xFF;            /* window */

  if (payload_len)
    memcpy(out + iphlen + tcphlen, payload, payload_len);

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

  /* ---- ANCHOR: feed PoC bytes to the API exactly as the reference does ---- */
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
    if (packet_checked) {
      memcpy(packet_checked, pkt, header->caplen);
      ndpi_workflow_process_packet(workflow, header, packet_checked);
      free(packet_checked);
    }
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  /* ---- EXPLORE: open the H3 RTSP-over-HTTP tunnelling route ----
   *
   * Drive hand-built in-memory IPv4/TCP packets straight through the
   * public ndpi_detection_process_packet() on a flow/id triple we own,
   * so that the extra-packet re-entry path (set up when HTTP was detected
   * above) runs ndpi_check_http_tcp with an Accept: x-rtsp-tunnelled
   * header and a Content-Type but no Content-Disposition. This is a
   * different call sequence (direct process_packet on our own flow) and
   * steers the dissector down the RTSP accept-line branch.
   */
  {
    struct ndpi_detection_module_struct *ndpi = workflow->ndpi_struct;
    struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    struct ndpi_id_struct *src = ndpi_malloc(SIZEOF_ID_STRUCT);
    struct ndpi_id_struct *dst = ndpi_malloc(SIZEOF_ID_STRUCT);

    if (ndpi && flow && src && dst) {
      memset(flow, 0, SIZEOF_FLOW_STRUCT);
      memset(src, 0, SIZEOF_ID_STRUCT);
      memset(dst, 0, SIZEOF_ID_STRUCT);

      /* First packet: an HTTP request carrying Content-Disposition,
         so content_disposition_line is set from THIS packet's buffer. */
      static const char req1_fixed[] =
        "GET /a HTTP/1.1\r\n"
        "Host: h\r\n"
        "Content-Disposition: attachment; filename=";
      /* Append fuzz-controlled filename / trailing bytes for the first
         packet so the Content-Disposition length is attacker-controlled
         (the u_int8_t truncation / over-long path). */
      uint8_t pkt1pay[2048];
      size_t fx = (Size > 512) ? 512 : Size;
      size_t p1len = 0;
      memcpy(pkt1pay, req1_fixed, sizeof(req1_fixed) - 1);
      p1len = sizeof(req1_fixed) - 1;
      if (fx) {
        memcpy(pkt1pay + p1len, Data, fx);
        p1len += fx;
      }
      {
        static const char tail1[] = ".exe\r\nContent-Type: video/mpeg\r\n\r\n";
        memcpy(pkt1pay + p1len, tail1, sizeof(tail1) - 1);
        p1len += sizeof(tail1) - 1;
      }

      /* Second packet: Accept: application/x-rtsp-tunnelled plus a
         Content-Type and NO Content-Disposition -> RTSP accept-line
         branch re-reads whatever stale content_disposition_line remains. */
      static const char req2_fixed[] =
        "GET /b HTTP/1.1\r\n"
        "Host: h\r\n"
        "Accept: application/x-rtsp-tunnelled\r\n"
        "Content-Type: audio/x-pn-realaudio\r\n";
      uint8_t pkt2pay[2048];
      size_t p2len = 0;
      memcpy(pkt2pay, req2_fixed, sizeof(req2_fixed) - 1);
      p2len = sizeof(req2_fixed) - 1;
      /* fuzz-owned extra header line(s) */
      if (Size > 512) {
        size_t extra = Size - 512;
        if (extra > 1024) extra = 1024;
        memcpy(pkt2pay + p2len, Data + 512, extra);
        p2len += extra;
      }
      {
        static const char tail2[] = "\r\n\r\n";
        memcpy(pkt2pay + p2len, tail2, sizeof(tail2) - 1);
        p2len += sizeof(tail2) - 1;
      }

      uint8_t frame[4096];
      int flen;
      uint64_t tick = 1;

      /* Packet 1 */
      flen = build_ipv4_tcp(frame, sizeof(frame), pkt1pay, p1len,
                            1000, 54321, 80);
      if (flen > 0) {
        uint8_t *exact = malloc((size_t)flen);
        if (exact) {
          memcpy(exact, frame, (size_t)flen);
          ndpi_detection_process_packet(ndpi, flow, exact,
                                        (unsigned short)flen, tick++, src, dst);
          free(exact);
        }
      }

      /* Packet 2 (same 5-tuple, next seq) -> extra-packet / RTSP branch */
      flen = build_ipv4_tcp(frame, sizeof(frame), pkt2pay, p2len,
                            1000 + (uint32_t)p1len, 54321, 80);
      if (flen > 0) {
        uint8_t *exact = malloc((size_t)flen);
        if (exact) {
          memcpy(exact, frame, (size_t)flen);
          ndpi_detection_process_packet(ndpi, flow, exact,
                                        (unsigned short)flen, tick++, src, dst);
          free(exact);
        }
      }

      /* A few more re-entries to keep the extra-packet machinery running. */
      {
        int k;
        for (k = 0; k < 3; k++) {
          flen = build_ipv4_tcp(frame, sizeof(frame), pkt2pay, p2len,
                                2000 + (uint32_t)(k * p2len), 54321, 80);
          if (flen > 0) {
            uint8_t *exact = malloc((size_t)flen);
            if (exact) {
              memcpy(exact, frame, (size_t)flen);
              ndpi_detection_process_packet(ndpi, flow, exact,
                                            (unsigned short)flen, tick++, src, dst);
              free(exact);
            }
          }
        }
      }
    }

    /* The library owns nothing of these allocations after we stop using
       them in this call; free our own scratch structs. */
    if (flow) ndpi_free(flow);
    if (src)  ndpi_free(src);
    if (dst)  ndpi_free(dst);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);

  return 0;
}
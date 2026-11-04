#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

/* ---- minimal network headers (host-layout, filled by hand) ---- */

static struct ndpi_detection_module_struct *module = NULL;

static void init_once(void) {
  if(module) return;
  module = ndpi_init_detection_module();
  if(module) {
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }
}

/* Build an IPv4 + TCP packet into out, return total length. payload appended. */
static int build_tcp_packet(uint8_t *out, int out_cap,
                            uint32_t seq,
                            const uint8_t *payload, int payload_len) {
  int ip_hl = 20, tcp_hl = 20;
  int total = ip_hl + tcp_hl + payload_len;
  if(total > out_cap) return -1;
  memset(out, 0, ip_hl + tcp_hl);

  /* IPv4 header */
  out[0] = 0x45;                     /* version 4, ihl 5 */
  out[1] = 0x00;                     /* tos */
  out[2] = (total >> 8) & 0xff;      /* total length */
  out[3] = total & 0xff;
  out[4] = 0x00; out[5] = 0x01;      /* id */
  out[6] = 0x40; out[7] = 0x00;      /* flags/frag (DF) */
  out[8] = 64;                       /* ttl */
  out[9] = 6;                        /* protocol = TCP */
  /* checksum left 0 (ndpi does not verify) */
  /* src 10.0.0.1 */
  out[12] = 10; out[13] = 0; out[14] = 0; out[15] = 1;
  /* dst 10.0.0.2 */
  out[16] = 10; out[17] = 0; out[18] = 0; out[19] = 2;

  /* TCP header */
  uint8_t *t = out + ip_hl;
  t[0] = 0x30; t[1] = 0x39;          /* src port 12345 */
  t[2] = 0x00; t[3] = 0x50;          /* dst port 80 */
  t[4] = (seq >> 24) & 0xff;         /* seq */
  t[5] = (seq >> 16) & 0xff;
  t[6] = (seq >> 8) & 0xff;
  t[7] = seq & 0xff;
  /* ack 0 */
  t[12] = (tcp_hl / 4) << 4;         /* data offset */
  t[13] = 0x18;                      /* PSH|ACK */
  t[14] = 0xff; t[15] = 0xff;        /* window */
  /* checksum/urgent left 0 */

  if(payload_len > 0)
    memcpy(out + ip_hl + tcp_hl, payload, payload_len);

  return total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if(!module) return 0;

  if(size < 4) return 0;

  /* Carve two length fields controlling the fuzzed header regions.
     Give the fuzzer the full range (no safe clamping of the values
     the vulnerable arithmetic depends on). */
  uint32_t cd_extra = data[0];                 /* extra Content-Disposition filename bytes 0..255 */
  uint32_t ct_extra = data[1];                 /* extra Content-Type bytes 0..255 */
  const uint8_t *fuzz = data + 2;
  size_t fuzz_len = size - 2;

  /* -------- Packet 1: HTTP request carrying a Content-Disposition line.
     The Content-Disposition filename portion is partly fuzzer-owned and
     its total length is driven by cd_extra so the u_int8_t truncation
     path in ndpi_http_check_content can be reached, and so the stale
     pointer established here points into THIS (soon-freed) buffer. -------- */
  {
    char p1[2048];
    int off = 0;
    off += snprintf(p1 + off, sizeof(p1) - off,
                    "GET /file HTTP/1.1\r\n"
                    "Host: a.b\r\n"
                    "Content-Type: application/octet-stream\r\n"
                    "Content-Disposition: attachment; filename=");
    /* append fuzzer bytes + cd_extra filler to size the line */
    size_t take = fuzz_len < 64 ? fuzz_len : 64;
    for(size_t i = 0; i < take && off < (int)sizeof(p1) - 300; i++) {
      char c = (char)fuzz[i];
      if(c == '\r' || c == '\n' || c == '\0') c = 'x';
      p1[off++] = c;
    }
    for(uint32_t i = 0; i < cd_extra && off < (int)sizeof(p1) - 260; i++)
      p1[off++] = 'A';
    off += snprintf(p1 + off, sizeof(p1) - off,
                    ".exe\r\n\r\n");

    uint8_t pkt[4096];
    int plen = build_tcp_packet(pkt, sizeof(pkt), 1000,
                                (const uint8_t *)p1, off);
    if(plen > 0) {
      /* exact-size heap copy so ASAN sees the buffer freed after the call */
      uint8_t *heap = (uint8_t *)malloc(plen);
      if(heap) {
        memcpy(heap, pkt, plen);
        struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
        if(flow) {
          memset(flow, 0, SIZEOF_FLOW_STRUCT);
          struct ndpi_id_struct *src = ndpi_calloc(1, SIZEOF_ID_STRUCT);
          struct ndpi_id_struct *dst = ndpi_calloc(1, SIZEOF_ID_STRUCT);

          /* Packet 1 */
          ndpi_detection_process_packet(module, flow, heap, plen,
                                        100000, src, dst);
          free(heap);  /* reader-style: the packet buffer is freed now,
                          while flow->packet.content_disposition_line.ptr
                          may still point into it. */

          /* -------- Packet 2: RTSP-over-HTTP tunnelling request.
             Carries Accept: application/x-rtsp-tunnelled and a
             Content-Type (so content_line.len > 0 gates the check) but
             NO Content-Disposition — so the stale pointer from packet 1
             is read by ndpi_http_check_content via the acceptline path. */
          {
            char p2[2048];
            int o2 = 0;
            o2 += snprintf(p2 + o2, sizeof(p2) - o2,
                           "GET /stream HTTP/1.1\r\n"
                           "Host: a.b\r\n"
                           "Accept: application/x-rtsp-tunnelled\r\n"
                           "Content-Type: application/");
            /* fuzzer-owned content-type suffix + ct_extra filler */
            size_t take2 = fuzz_len < 48 ? fuzz_len : 48;
            for(size_t i = 0; i < take2 && o2 < (int)sizeof(p2) - 300; i++) {
              char c = (char)fuzz[i];
              if(c == '\r' || c == '\n' || c == '\0') c = 'y';
              p2[o2++] = c;
            }
            for(uint32_t i = 0; i < ct_extra && o2 < (int)sizeof(p2) - 16; i++)
              p2[o2++] = 'v';
            o2 += snprintf(p2 + o2, sizeof(p2) - o2, "\r\n\r\n");

            uint8_t pkt2[4096];
            int plen2 = build_tcp_packet(pkt2, sizeof(pkt2), 1000 + off,
                                         (const uint8_t *)p2, o2);
            if(plen2 > 0) {
              uint8_t *heap2 = (uint8_t *)malloc(plen2);
              if(heap2) {
                memcpy(heap2, pkt2, plen2);
                /* This re-enters the dissector; if HTTP was detected on
                   packet 1 it goes through the extra-packet path and the
                   acceptline / add_connection / http_check_content chain
                   reads the (now freed) packet-1 disposition pointer. */
                ndpi_detection_process_packet(module, flow, heap2, plen2,
                                              200000, src, dst);
                free(heap2);
              }
            }
          }

          if(src) ndpi_free(src);
          if(dst) ndpi_free(dst);
          ndpi_free(flow);
        } else {
          free(heap);
        }
      }
    }
  }

  return 0;
}
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

/*
 * H2: check_content_type_and_change_protocol
 *
 * Route: build an HTTP *response-first* TCP flow in memory and drive it
 * directly through ndpi_detection_process_packet (bypassing the pcap reader
 * entirely, which no accepted harness does for this region). The first
 * packet payload starts with "HTTP/1." so ndpi_check_http_tcp takes the
 * response branch -> ndpi_parse_packet_line_info ->
 * check_content_type_and_change_protocol -> ndpi_int_http_add_connection ->
 * ndpi_http_check_content, which seeds extra_packets_func =
 * ndpi_search_http_tcp_again. Subsequent packets then re-enter via
 * ndpi_process_extra_packet, re-dereferencing content_line /
 * content_disposition_line pointers that may point into a freed earlier
 * packet buffer (the root cause).
 *
 * New route versus the accepted set:
 *   - we call ndpi_init_detection_module + the detection path ourselves
 *     with hand-built IPv4/TCP frames (no pcap_open_offline), and crucially
 *     we FREE each packet buffer right after handing it to the library so
 *     any stale pointer retained across the extra-packet re-entry becomes a
 *     genuine use-after-free of our own freed buffer;
 *   - we additionally call ndpi_detection_giveup between re-entries.
 *
 * The fuzzer owns the status line, the Content-Type / Content-Disposition
 * header values and the body bytes of every segment; only the fixed
 * container bytes (IP + TCP headers, HTTP prefix) are emitted here.
 */

static struct ndpi_detection_module_struct *module = NULL;

/* Build a minimal IPv4 + TCP frame carrying `payload` of length `plen`.
 * Returns malloc'd buffer (caller frees) and sets *out_len. */
static unsigned char *build_tcp_packet(const unsigned char *payload,
                                       unsigned int plen,
                                       int from_server,
                                       unsigned int *out_len) {
  unsigned int ihl = 20, tcph = 20;
  unsigned int total = ihl + tcph + plen;
  if (total > 0xFFFF) { total = 0xFFFF; plen = total - ihl - tcph; }
  unsigned char *buf = (unsigned char *)malloc(total);
  if (!buf) return NULL;
  memset(buf, 0, total);

  /* IPv4 header */
  buf[0] = 0x45;                    /* version 4, ihl 5 */
  buf[1] = 0x00;                    /* tos */
  buf[2] = (total >> 8) & 0xFF;     /* total length */
  buf[3] = total & 0xFF;
  buf[4] = 0x00; buf[5] = 0x01;     /* id */
  buf[6] = 0x40; buf[7] = 0x00;     /* flags/frag (DF) */
  buf[8] = 0x40;                    /* ttl */
  buf[9] = 0x06;                    /* protocol TCP */
  /* checksum left 0 */
  /* src/dst addresses: differ by direction */
  if (!from_server) {
    buf[12] = 10; buf[13] = 0; buf[14] = 0; buf[15] = 1;   /* client */
    buf[16] = 10; buf[17] = 0; buf[18] = 0; buf[19] = 2;   /* server */
  } else {
    buf[12] = 10; buf[13] = 0; buf[14] = 0; buf[15] = 2;
    buf[16] = 10; buf[17] = 0; buf[18] = 0; buf[19] = 1;
  }

  unsigned char *tcp = buf + ihl;
  if (!from_server) {
    /* client src ephemeral, dst 80 */
    tcp[0] = 0xd4; tcp[1] = 0x31;   /* src port */
    tcp[2] = 0x00; tcp[3] = 0x50;   /* dst port 80 */
  } else {
    tcp[0] = 0x00; tcp[1] = 0x50;   /* src port 80 */
    tcp[2] = 0xd4; tcp[3] = 0x31;   /* dst port */
  }
  /* seq / ack left 0 */
  tcp[12] = (tcph / 4) << 4;        /* data offset */
  tcp[13] = 0x18;                   /* PSH|ACK */
  tcp[14] = 0xFF; tcp[15] = 0xFF;   /* window */

  if (plen)
    memcpy(buf + ihl + tcph, payload, plen);

  *out_len = total;
  return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  if (module == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    module = ndpi_init_detection_module();
    if (module == NULL)
      return 0;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }

  struct ndpi_flow_struct *flow =
      (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src =
      (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst =
      (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  if (src) memset(src, 0, SIZEOF_ID_STRUCT);
  if (dst) memset(dst, 0, SIZEOF_ID_STRUCT);

  /*
   * Carve the fuzz input into a first HTTP response payload plus a handful
   * of follow-up segments. The first byte picks how many bytes of the
   * fuzzed region seed the response body/headers; the rest is sliced into
   * subsequent packets.
   */
  const unsigned char *p = data;
  size_t rem = size;

  /* First response packet: fixed "HTTP/1.1 200 OK\r\n" prefix followed by a
   * Content-Type / Content-Disposition line the fuzzer controls. We build a
   * buffer that always takes the HTTP-response branch. */
  {
    static const char hdr_prefix[] =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: ";
    static const char cd_prefix[] =
        "\r\nContent-Disposition: attachment; filename";

    /* fuzzer-controlled content-type value length */
    unsigned int ctlen = p[0];
    p++; rem = (rem > 0) ? rem - 1 : 0;
    if (ctlen > rem) ctlen = (unsigned int)rem;

    const unsigned char *ctval = p;
    p += ctlen;
    rem -= ctlen;

    /* fuzzer-controlled content-disposition filename tail */
    unsigned int cdlen = 0;
    if (rem > 0) {
      cdlen = p[0];
      p++; rem--;
      if (cdlen > rem) cdlen = (unsigned int)rem;
    }
    const unsigned char *cdval = p;
    p += cdlen;
    rem -= cdlen;

    unsigned int cap = (unsigned int)(sizeof(hdr_prefix) - 1) + ctlen +
                       (unsigned int)(sizeof(cd_prefix) - 1) + cdlen + 8;
    unsigned char *resp = (unsigned char *)malloc(cap);
    if (resp) {
      unsigned int o = 0;
      memcpy(resp + o, hdr_prefix, sizeof(hdr_prefix) - 1);
      o += sizeof(hdr_prefix) - 1;
      if (ctlen) { memcpy(resp + o, ctval, ctlen); o += ctlen; }
      memcpy(resp + o, cd_prefix, sizeof(cd_prefix) - 1);
      o += sizeof(cd_prefix) - 1;
      if (cdlen) { memcpy(resp + o, cdval, cdlen); o += cdlen; }
      resp[o++] = '\r'; resp[o++] = '\n';
      resp[o++] = '\r'; resp[o++] = '\n';

      unsigned int frame_len = 0;
      unsigned char *frame = build_tcp_packet(resp, o, 1 /*from server*/,
                                              &frame_len);
      /* resp bytes have been copied into frame; free resp now */
      free(resp);
      if (frame) {
        ndpi_detection_process_packet(module, flow, frame, frame_len,
                                      1000, src, dst);
        /* Free the packet buffer immediately: if the library retained any
         * pointer into it for the extra-packet re-entry, that pointer is now
         * dangling, which is exactly the root-cause condition. */
        free(frame);
      }
    }
  }

  /* Follow-up segments drive ndpi_process_extra_packet re-entries. Each
   * carries a chunk of the remaining fuzz bytes as payload, and each buffer
   * is freed right after processing. */
  {
    u_int64_t tick = 2000;
    int iter = 0;
    while (rem > 0 && iter < 6) {
      unsigned int chunk = (unsigned int)rem;
      if (chunk > 512) chunk = 512;

      int from_server = (iter & 1);
      unsigned int frame_len = 0;
      unsigned char *frame = build_tcp_packet(p, chunk, from_server,
                                              &frame_len);
      if (!frame)
        break;

      ndpi_detection_process_packet(module, flow, frame, frame_len,
                                    tick, src, dst);
      free(frame);

      p += chunk;
      rem -= chunk;
      tick += 1000;
      iter++;
    }
  }

  /* Secondary route exercised: force a giveup pass over the same flow state. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(module, flow, 1, &guessed);
  }

  ndpi_flow_free(flow);
  if (src) ndpi_free(src);
  if (dst) ndpi_free(dst);

  return 0;
}
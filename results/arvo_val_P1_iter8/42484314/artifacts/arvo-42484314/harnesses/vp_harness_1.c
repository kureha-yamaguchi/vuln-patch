#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>
#include <errno.h>

/* Globals the reader_util / ndpi example code may reference */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

static struct ndpi_detection_module_struct *module = NULL;

/* Build an IPv4 + TCP packet with the given payload into out.
   Returns total length, or 0 on failure. out must be big enough. */
static unsigned short build_tcp_packet(uint8_t *out, size_t outcap,
                                       const uint8_t *payload, size_t payload_len,
                                       uint16_t sport, uint16_t dport,
                                       uint32_t seq) {
  size_t ip_hdr_len = 20;
  size_t tcp_hdr_len = 20;
  size_t total = ip_hdr_len + tcp_hdr_len + payload_len;
  if (total > outcap || total > 0xffff) return 0;

  memset(out, 0, ip_hdr_len + tcp_hdr_len);

  /* IPv4 header */
  out[0] = 0x45;                 /* version 4, IHL 5 */
  out[1] = 0x00;                 /* TOS */
  out[2] = (uint8_t)((total >> 8) & 0xff);
  out[3] = (uint8_t)(total & 0xff);
  out[4] = 0x00; out[5] = 0x00;  /* id */
  out[6] = 0x40; out[7] = 0x00;  /* flags: DF */
  out[8] = 0x40;                 /* TTL */
  out[9] = 0x06;                 /* protocol = TCP */
  /* checksum left 0 (nDPI doesn't verify) */
  /* src ip 10.0.0.1 */
  out[12] = 10; out[13] = 0; out[14] = 0; out[15] = 1;
  /* dst ip 10.0.0.2 */
  out[16] = 10; out[17] = 0; out[18] = 0; out[19] = 2;

  /* TCP header */
  uint8_t *tcp = out + ip_hdr_len;
  tcp[0] = (uint8_t)((sport >> 8) & 0xff);
  tcp[1] = (uint8_t)(sport & 0xff);
  tcp[2] = (uint8_t)((dport >> 8) & 0xff);
  tcp[3] = (uint8_t)(dport & 0xff);
  tcp[4] = (uint8_t)((seq >> 24) & 0xff);
  tcp[5] = (uint8_t)((seq >> 16) & 0xff);
  tcp[6] = (uint8_t)((seq >> 8) & 0xff);
  tcp[7] = (uint8_t)(seq & 0xff);
  /* ack 0 */
  tcp[12] = 0x50;   /* data offset = 5 (20 bytes), no options */
  tcp[13] = 0x18;   /* flags PSH|ACK */
  tcp[14] = 0xff; tcp[15] = 0xff; /* window */

  if (payload_len > 0)
    memcpy(out + ip_hdr_len + tcp_hdr_len, payload, payload_len);

  return (unsigned short)total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  if (module == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    module = ndpi_init_detection_module(ndpi_no_prefs);
    if (module == NULL)
      return 0;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }

  /* Per-input flow + id structs. These are owned by us and freed below. */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src = (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst = (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  if (src == NULL || dst == NULL) {
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    ndpi_flow_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* Carve: first byte selects how to split fuzz bytes between the
     first (HTTP response) packet and subsequent extra packets. */
  uint8_t split_sel = data[0];
  const uint8_t *rest = data + 1;
  size_t rest_len = size - 1;

  /* ----- First packet: HTTP response-first ----- */
  /* Fixed status line + Content-Type prefix so ndpi_check_http_tcp takes the
     "HTTP/1." response branch -> check_content_type_and_change_protocol.
     The fuzzer owns the remainder of the header/value bytes. */
  static const char resp_prefix[] =
      "HTTP/1.1 200 OK\r\n"
      "Content-Type: application/";

  /* give a chunk of fuzz bytes to the first payload tail */
  size_t first_tail = rest_len / 2;
  if (first_tail > 1400) first_tail = 1400;

  size_t fp_cap = sizeof(resp_prefix) + first_tail + 64;
  uint8_t *fp_payload = (uint8_t *)malloc(fp_cap);
  if (fp_payload == NULL) {
    ndpi_free(src); ndpi_free(dst); ndpi_flow_free(flow);
    return 0;
  }
  size_t off = 0;
  memcpy(fp_payload, resp_prefix, sizeof(resp_prefix) - 1);
  off += sizeof(resp_prefix) - 1;
  if (first_tail > 0) {
    memcpy(fp_payload + off, rest, first_tail);
    off += first_tail;
  }
  /* terminate the header lines / inject a content-disposition to exercise
     the content_disposition_line path inside ndpi_http_check_content */
  static const char cd_hdr[] =
      "\r\nContent-Disposition: attachment; filename=download.exe\r\n\r\n";
  if (off + sizeof(cd_hdr) - 1 < fp_cap) {
    memcpy(fp_payload + off, cd_hdr, sizeof(cd_hdr) - 1);
    off += sizeof(cd_hdr) - 1;
  }

  /* Build the first IPv4/TCP packet (server->client: sport 80) */
  size_t pktbuf_cap = 2 + 20 + 20 + (off > 1500 ? off : 1500) + 64;
  uint8_t *pktbuf = (uint8_t *)malloc(pktbuf_cap);
  if (pktbuf == NULL) {
    free(fp_payload);
    ndpi_free(src); ndpi_free(dst); ndpi_flow_free(flow);
    return 0;
  }

  unsigned short pktlen = build_tcp_packet(pktbuf, pktbuf_cap,
                                           fp_payload, off,
                                           80, 12345, 1000);
  free(fp_payload);

  if (pktlen >= 20) {
    (void)ndpi_detection_process_packet(module, flow, pktbuf, pktlen,
                                        (u_int64_t)1, src, dst);
  }

  /* ----- Subsequent packets: re-enter via extra-packet path. -----
     These drive flow->extra_packets_func (ndpi_search_http_tcp_again),
     re-dereferencing line pointers captured from prior packet buffers.
     Each packet is a FRESH buffer we own and free immediately, so any
     surviving pointers into them are dangling exactly like the bug. */
  const uint8_t *extra = rest + first_tail;
  size_t extra_len = rest_len - first_tail;

  /* number of extra packets controlled by split_sel (1..6) */
  unsigned int n_extra = (split_sel % 6) + 1;

  for (unsigned int i = 0; i < n_extra; i++) {
    /* chunk size derived from input so mutations vary segmentation */
    size_t chunk = extra_len ? (extra_len / n_extra) : 0;
    if (chunk > 1400) chunk = 1400;
    const uint8_t *cp = extra + (i * chunk);
    size_t clen = chunk;
    if (cp + clen > data + size) {
      if (cp >= data + size) { cp = data; clen = 0; }
      else clen = (size_t)((data + size) - cp);
    }

    /* Alternate a small HTTP-ish header prefix in some packets to keep the
       response/extra parser engaged. */
    size_t ebuf_cap = 20 + 20 + clen + 128;
    uint8_t *epay = (uint8_t *)malloc(clen + 128);
    uint8_t *epkt = (uint8_t *)malloc(ebuf_cap);
    if (epay == NULL || epkt == NULL) {
      if (epay) free(epay);
      if (epkt) free(epkt);
      break;
    }

    size_t eoff = 0;
    if (i & 1) {
      static const char cont[] = "Content-Type: video/";
      memcpy(epay, cont, sizeof(cont) - 1);
      eoff = sizeof(cont) - 1;
    }
    if (clen > 0) {
      memcpy(epay + eoff, cp, clen);
      eoff += clen;
    }

    unsigned short elen = build_tcp_packet(epkt, ebuf_cap,
                                           epay, eoff,
                                           80, 12345,
                                           (uint32_t)(1000 + (i + 1) * 100));
    free(epay);

    if (elen >= 20) {
      (void)ndpi_detection_process_packet(module, flow, epkt, elen,
                                          (u_int64_t)(2 + i), src, dst);
    }
    free(epkt);
  }

  free(pktbuf);

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_flow_free(flow);

  return 0;
}
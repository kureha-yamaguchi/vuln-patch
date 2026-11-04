#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* Globals expected by reader_util.h's dependencies, as in the reference harness */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/*
 * H7: ndpi_process_extra_packet route.
 *
 * We drive the public ndpi_detection_process_packet API directly (bypassing
 * the PCAP container and reader_util's generic loop), re-using ONE flow object
 * across several synthetic TCP/HTTP packets on the same 5-tuple.
 *
 * Packet #1 is a crafted HTTP request that makes the HTTP dissector detect
 * HTTP and arm flow->check_extra_packets / extra_packets_func
 * (= ndpi_search_http_tcp_again). Subsequent packets then flow through
 * ndpi_detection_process_packet -> ndpi_process_extra_packet ->
 * extra_packets_func, exactly the re-entry mechanism the root cause blames
 * for leaving content_line.ptr / content_disposition_line.ptr dangling.
 *
 * The fuzzer owns the payload bytes of the later packets, so it can vary the
 * header content (Content-Type / Content-Disposition / body) that reaches
 * ndpi_http_check_content on the stale-pointer path.
 */

static struct ndpi_detection_module_struct *module = NULL;

/* Build a minimal IPv4 + TCP packet into out, return total length (or 0). */
static int build_ip_tcp_packet(uint8_t *out, size_t out_cap,
                               const uint8_t *payload, size_t payload_len,
                               uint16_t sport, uint16_t dport) {
  const size_t ip_hdr_len = 20;
  const size_t tcp_hdr_len = 20;
  size_t total = ip_hdr_len + tcp_hdr_len + payload_len;

  if(total > out_cap || total > 0xFFFF)
    return 0;

  memset(out, 0, ip_hdr_len + tcp_hdr_len);

  /* --- IPv4 header --- */
  out[0] = 0x45;                 /* version 4, IHL 5 */
  out[1] = 0x00;                 /* DSCP/ECN */
  out[2] = (uint8_t)(total >> 8);
  out[3] = (uint8_t)(total & 0xFF);
  out[4] = 0x00; out[5] = 0x01;  /* id */
  out[6] = 0x40; out[7] = 0x00;  /* flags: DF */
  out[8] = 0x40;                 /* ttl */
  out[9] = 0x06;                 /* protocol = TCP */
  out[10] = 0x00; out[11] = 0x00;/* checksum (ignored) */
  /* src ip 10.0.0.1 */
  out[12] = 10; out[13] = 0; out[14] = 0; out[15] = 1;
  /* dst ip 10.0.0.2 */
  out[16] = 10; out[17] = 0; out[18] = 0; out[19] = 2;

  /* --- TCP header --- */
  uint8_t *tcp = out + ip_hdr_len;
  tcp[0] = (uint8_t)(sport >> 8);
  tcp[1] = (uint8_t)(sport & 0xFF);
  tcp[2] = (uint8_t)(dport >> 8);
  tcp[3] = (uint8_t)(dport & 0xFF);
  /* seq */
  tcp[4] = 0; tcp[5] = 0; tcp[6] = 0; tcp[7] = 1;
  /* ack */
  tcp[8] = 0; tcp[9] = 0; tcp[10] = 0; tcp[11] = 0;
  tcp[12] = (uint8_t)((tcp_hdr_len / 4) << 4); /* data offset */
  tcp[13] = 0x18;                /* PSH + ACK */
  tcp[14] = 0xFF; tcp[15] = 0xFF;/* window */
  tcp[16] = 0x00; tcp[17] = 0x00;/* checksum (ignored) */
  tcp[18] = 0x00; tcp[19] = 0x00;/* urgent ptr */

  if(payload_len > 0)
    memcpy(out + ip_hdr_len + tcp_hdr_len, payload, payload_len);

  return (int)total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* One-time module init */
  if(module == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    module = ndpi_init_detection_module(ndpi_no_prefs);
    if(module == NULL)
      return 0;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }

  /* Need a few bytes to be useful */
  if(size < 4)
    return 0;

  /* Fresh flow + id structs per input (the library owns their internal state
     during the run; we free them at the end). */
  struct ndpi_flow_struct *flow =
      (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if(flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src =
      (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst =
      (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  if(src == NULL || dst == NULL) {
    if(src) ndpi_free(src);
    if(dst) ndpi_free(dst);
    ndpi_flow_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* --- Packet #1: a crafted HTTP request that arms the extra-packet path --- */
  static const char http_req[] =
      "GET /file.exe HTTP/1.1\r\n"
      "Host: example.com\r\n"
      "Content-Type: application/octet-stream\r\n"
      "Content-Disposition: attachment; filename=\"payload.exe\"\r\n"
      "\r\n";

  uint8_t pktbuf[2048];
  int plen;

  plen = build_ip_tcp_packet(pktbuf, sizeof(pktbuf),
                             (const uint8_t *)http_req,
                             sizeof(http_req) - 1,
                             htons(49152), htons(80));
  if(plen > 0) {
    /* NOTE: allocate an exact-size scratch buffer so ASan sees overflows,
       same spirit as the reference harness. */
    uint8_t *checked = (uint8_t *)malloc((size_t)plen);
    if(checked) {
      memcpy(checked, pktbuf, (size_t)plen);
      ndpi_detection_process_packet(module, flow, checked,
                                    (unsigned short)plen,
                                    (u_int64_t)1000, src, dst);
      free(checked);
    }
  }

  /*
   * --- Extra packets: fuzzer owns their payload bytes ---
   *
   * We carve the remaining input into several chunks and feed each as the
   * payload of a subsequent packet on the SAME 5-tuple. After packet #1 armed
   * check_extra_packets, these go through ndpi_process_extra_packet ->
   * ndpi_search_http_tcp_again, re-running ndpi_http_check_content over
   * whatever line pointers the flow still holds — the root-cause lifetime
   * mismatch this harness probes.
   *
   * Give libFuzzer the full range of the first byte: it selects how many
   * extra packets and how the payload is split, so the number and size of
   * re-entries are not clamped to a "safe" value.
   */
  uint8_t nchunks = data[0];
  if(nchunks == 0) nchunks = 1;
  if(nchunks > 12) nchunks = 12;

  const uint8_t *body = data + 1;
  size_t body_len = size - 1;

  if(body_len > 0) {
    size_t base = body_len / nchunks;
    if(base == 0) base = 1;

    size_t off = 0;
    u_int64_t tick = 2000;
    for(uint8_t i = 0; i < nchunks && off < body_len; i++) {
      size_t chunk = base;
      if(off + chunk > body_len)
        chunk = body_len - off;
      if(chunk > 1400)
        chunk = 1400;

      plen = build_ip_tcp_packet(pktbuf, sizeof(pktbuf),
                                 body + off, chunk,
                                 htons(49152), htons(80));
      if(plen > 0) {
        uint8_t *checked = (uint8_t *)malloc((size_t)plen);
        if(checked) {
          memcpy(checked, pktbuf, (size_t)plen);
          ndpi_detection_process_packet(module, flow, checked,
                                        (unsigned short)plen,
                                        tick, src, dst);
          free(checked);
        }
      }

      off += chunk;
      tick += 1000;
    }
  }

  /* Force the dissector to wrap up, exercising giveup on this flow state too. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(module, flow, enable_protocol_guess, &guessed);
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_flow_free(flow);

  return 0;
}
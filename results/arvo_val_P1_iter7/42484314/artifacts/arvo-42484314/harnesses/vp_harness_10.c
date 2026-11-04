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

/* globals the project's reader_util expects (match reference harness) */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

static struct ndpi_detection_module_struct *module = NULL;

static void init_module(void) {
  NDPI_PROTOCOL_BITMASK all;
  module = ndpi_init_detection_module(ndpi_no_prefs);
  if(module == NULL)
    return;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(module, &all);
  ndpi_finalize_initalization(module);
}

/*
 * Build a minimal IPv6/TCP packet carrying an HTTP payload.
 * Returns malloc'd buffer (caller frees) and sets *out_len.
 * tcp_seq is carried so the connection tracker keeps packets in one flow.
 */
static uint8_t *build_ipv6_tcp_http(const uint8_t *payload, uint16_t plen,
                                    uint32_t tcp_seq, uint16_t *out_len) {
  /* IPv6 fixed header (40) + TCP header (20) + payload */
  uint16_t ip6_len = 40;
  uint16_t tcp_len = 20;
  uint32_t total = ip6_len + tcp_len + plen;
  uint8_t *buf = (uint8_t *)malloc(total);
  if(buf == NULL)
    return NULL;
  memset(buf, 0, total);

  /* --- IPv6 header --- */
  /* version(4)/traffic class(8)/flow label(20): set version=6 */
  buf[0] = 0x60;
  /* payload length (TCP header + data) */
  uint16_t pl = tcp_len + plen;
  buf[4] = (pl >> 8) & 0xff;
  buf[5] = pl & 0xff;
  /* next header = TCP (6) */
  buf[6] = 6;
  /* hop limit */
  buf[7] = 64;
  /* src addr bytes 8..23 : constant 5-tuple */
  buf[8] = 0x20; buf[9] = 0x01; buf[23] = 0x01;
  /* dst addr bytes 24..39 : constant */
  buf[24] = 0x20; buf[25] = 0x01; buf[39] = 0x02;

  /* --- TCP header at offset 40 --- */
  uint8_t *tcp = buf + 40;
  /* source port 12345, dest port 80 */
  uint16_t sport = htons(12345);
  uint16_t dport = htons(80);
  memcpy(tcp + 0, &sport, 2);
  memcpy(tcp + 2, &dport, 2);
  /* seq number */
  uint32_t seq_n = htonl(tcp_seq);
  memcpy(tcp + 4, &seq_n, 4);
  /* ack number = 0 */
  /* data offset: 5 words (20 bytes) in high nibble */
  tcp[12] = 0x50;
  /* flags: ACK | PSH */
  tcp[13] = 0x18;
  /* window */
  tcp[14] = 0xff; tcp[15] = 0xff;

  /* --- payload --- */
  if(plen)
    memcpy(buf + 40 + 20, payload, plen);

  *out_len = (uint16_t)total;
  return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if(module == NULL) {
    init_module();
    if(module == NULL)
      return 0;
  }

  if(size < 4)
    return 0;

  /*
   * Carve the input into up to a few HTTP segments. The first byte picks
   * how the remaining bytes are split across TCP segments of the SAME flow,
   * so the fuzzer owns the HTTP payloads but the transport scaffold is fixed.
   *
   * To drive the H6 route (IPv6 extra-packet re-entry) we:
   *   - send one or more HTTP request/response segments that get HTTP detected,
   *   - then send further segments via the extra-packet path,
   *   - and we FREE each prior packet buffer before processing the next,
   *     so any stale (ptr,len) kept in the flow points to freed memory.
   */

  /* Allocate our own flow + id structs; manage their lifetime ourselves. */
  struct ndpi_flow_struct *flow = (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if(flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src = (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst = (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  if(src == NULL || dst == NULL) {
    if(src) ndpi_free(src);
    if(dst) ndpi_free(dst);
    ndpi_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  uint8_t nseg = (data[0] % 6) + 1; /* 1..6 segments, matches extra-packet budget */
  const uint8_t *body = data + 1;
  size_t body_len = size - 1;

  if(body_len == 0) {
    ndpi_free(src);
    ndpi_free(dst);
    ndpi_free(flow);
    return 0;
  }

  size_t chunk = body_len / nseg;
  if(chunk == 0) chunk = body_len;

  uint32_t seq = 1000;
  uint8_t *prev_pkt = NULL; /* packet buffer still owned by caller across the next call */

  uint8_t prev_detected = 0;
  uint8_t prev_check_extra = 0;

  for(uint8_t s = 0; s < nseg; s++) {
    size_t off = (size_t)s * chunk;
    if(off >= body_len)
      break;
    size_t this_len = chunk;
    if(s == nseg - 1 || off + this_len > body_len)
      this_len = body_len - off;
    if(this_len > 1400)
      this_len = 1400;

    uint16_t pkt_len = 0;
    uint8_t *pkt = build_ipv6_tcp_http(body + off, (uint16_t)this_len, seq, &pkt_len);
    if(pkt == NULL)
      break;

    /*
     * Free the PREVIOUS packet buffer now, BEFORE this call. If the library
     * kept a (ptr,len) into the previous packet's payload in the flow (the
     * root cause), this call reads freed memory.  This is the deliberate
     * stale-pointer exercise, over the IPv6 transport branch.
     */
    if(prev_pkt != NULL) {
      free(prev_pkt);
      prev_pkt = NULL;
    }

    uint8_t was_extra = flow->check_extra_packets;

    ndpi_protocol r = ndpi_detection_process_packet(module, flow, pkt, pkt_len,
                                                    (u_int64_t)(s + 1) * 1000,
                                                    src, dst);
    (void)r;

    /* ----- metamorphic / state oracle on the extra-packet machine ----- */
    /* Once a protocol is detected and extra-packet checking is requested,
       the budget counter must never exceed the declared max. A violation
       means the extra-packet state machine lost track of its own bound,
       which is exactly the family of bugs that lets stale state be
       re-consulted past where the dissector expects. */
    if(flow->check_extra_packets) {
      if(flow->max_extra_packets_to_check != 0 &&
         flow->num_extra_packets_checked > flow->max_extra_packets_to_check) {
        fprintf(stderr,
                "[oracle:extra_budget] num_extra=%u exceeds max=%u\n",
                (unsigned)flow->num_extra_packets_checked,
                (unsigned)flow->max_extra_packets_to_check);
        abort();
      }
    }

    /* If detection previously reported "done with extra packets"
       (was_extra set, now cleared) the extra_packets_func must be NULL;
       a surviving callback would re-enter the dissector on freed state. */
    if(was_extra && !flow->check_extra_packets) {
      if(flow->extra_packets_func != NULL) {
        fprintf(stderr,
                "[oracle:extra_func] extra_packets_func still set after "
                "check_extra_packets cleared\n");
        abort();
      }
    }

    prev_detected = (flow->detected_protocol_stack[0] != NDPI_PROTOCOL_UNKNOWN);
    prev_check_extra = flow->check_extra_packets;
    (void)prev_detected;
    (void)prev_check_extra;

    /* keep this packet alive only until the NEXT call frees it */
    prev_pkt = pkt;
    seq += (uint32_t)this_len;
  }

  if(prev_pkt != NULL)
    free(prev_pkt);

  /* our structs are not owned by the library; free them */
  ndpi_free(src);
  ndpi_free(dst);
  ndpi_free(flow);

  return 0;
}
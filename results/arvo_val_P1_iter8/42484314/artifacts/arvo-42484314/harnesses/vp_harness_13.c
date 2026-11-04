#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "reader_util.h"
#include "ndpi_api.h"

#include <errno.h>

/* Globals the reader_util translation unit expects */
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
  struct ndpi_workflow_prefs prefs;

  memset(&prefs, 0, sizeof(prefs));
  prefs.decode_tunnels = 1;
  prefs.num_roots = 16;
  prefs.max_ndpi_flows = 1024;
  prefs.quiet_mode = 1;

  module = ndpi_init_detection_module(&prefs);
  if(module == NULL)
    return;

  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(module, &all);
  ndpi_finalize_initalization(module);
}

/*
 * Build a minimal IPv4 + TCP packet with the given payload.
 * Returns malloc'd buffer (caller frees) and sets *out_len.
 */
static unsigned char *build_tcp_packet(const unsigned char *payload, uint16_t plen,
                                       uint16_t sport, uint16_t dport,
                                       uint16_t *out_len) {
  const uint16_t ip_hdr_len = 20;
  const uint16_t tcp_hdr_len = 20;
  uint32_t total = ip_hdr_len + tcp_hdr_len + plen;
  unsigned char *buf;

  if(total > 65535)
    return NULL;

  buf = (unsigned char *)malloc(total);
  if(buf == NULL)
    return NULL;
  memset(buf, 0, total);

  /* IPv4 header */
  buf[0] = 0x45;                 /* version 4, IHL 5 */
  buf[1] = 0x00;                 /* DSCP/ECN */
  buf[2] = (total >> 8) & 0xff;  /* total length hi */
  buf[3] = total & 0xff;         /* total length lo */
  buf[4] = 0x00; buf[5] = 0x01;  /* id */
  buf[6] = 0x40; buf[7] = 0x00;  /* flags / frag */
  buf[8] = 0x40;                 /* TTL */
  buf[9] = 0x06;                 /* protocol = TCP */
  buf[10] = 0x00; buf[11] = 0x00;/* checksum (unverified) */
  /* src ip 10.0.0.1 */
  buf[12] = 10; buf[13] = 0; buf[14] = 0; buf[15] = 1;
  /* dst ip 10.0.0.2 */
  buf[16] = 10; buf[17] = 0; buf[18] = 0; buf[19] = 2;

  /* TCP header */
  buf[20] = (sport >> 8) & 0xff; buf[21] = sport & 0xff;
  buf[22] = (dport >> 8) & 0xff; buf[23] = dport & 0xff;
  buf[24] = 0x00; buf[25] = 0x00; buf[26] = 0x00; buf[27] = 0x01; /* seq */
  buf[28] = 0x00; buf[29] = 0x00; buf[30] = 0x00; buf[31] = 0x00; /* ack */
  buf[32] = (tcp_hdr_len / 4) << 4; /* data offset = 5 words */
  buf[33] = 0x18;                /* flags PSH|ACK */
  buf[34] = 0xff; buf[35] = 0xff;/* window */
  buf[36] = 0x00; buf[37] = 0x00;/* checksum */
  buf[38] = 0x00; buf[39] = 0x00;/* urg ptr */

  if(plen > 0 && payload != NULL)
    memcpy(buf + ip_hdr_len + tcp_hdr_len, payload, plen);

  *out_len = (uint16_t)total;
  return buf;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct ndpi_flow_struct *flow;
  struct ndpi_id_struct *src, *dst;
  unsigned char *pkt;
  uint16_t pkt_len;
  unsigned char *payload;
  uint16_t payload_len;
  u_int64_t ts = 1;

  if(module == NULL) {
    init_module();
    if(module == NULL)
      return 0;
  }

  if(size < 1)
    return 0;

  /* Allocate per-flow structures the library owns during this call. */
  flow = (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if(flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  src = (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  dst = (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  if(src == NULL || dst == NULL) {
    if(src) ndpi_free(src);
    if(dst) ndpi_free(dst);
    ndpi_flow_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /*
   * First packet: force the AppleJuice TCP branch.
   * ndpi_search_applejuice_tcp requires:
   *   payload[0..5] == "ajprot", payload[6]==0x0d, payload[7]==0x0a,
   *   payload_packet_len > 7.
   * We splice fuzz bytes into the trailing portion so the dialect is
   * entered deterministically but the body stays mutable.
   */
  {
    uint16_t max_body = 512;
    uint16_t body_len = 8;
    uint16_t avail;

    avail = (size > max_body) ? max_body : (uint16_t)size;
    payload_len = (uint16_t)(8 + avail);
    payload = (unsigned char *)malloc(payload_len);
    if(payload == NULL) {
      ndpi_free(src);
      ndpi_free(dst);
      ndpi_flow_free(flow);
      return 0;
    }
    memcpy(payload, "ajprot", 6);
    payload[6] = 0x0d;
    payload[7] = 0x0a;
    if(avail > 0)
      memcpy(payload + 8, data, avail);
    (void)body_len;

    pkt = build_tcp_packet(payload, payload_len, 0x1234, 0x5678, &pkt_len);
    free(payload);
    if(pkt != NULL) {
      /* fresh buffer each call; library caches nothing beyond our free */
      unsigned char *owned = (unsigned char *)malloc(pkt_len);
      if(owned != NULL) {
        memcpy(owned, pkt, pkt_len);
        ndpi_detection_process_packet(module, flow, owned, pkt_len, ts++, src, dst);
        free(owned);
      }
      free(pkt);
    }
  }

  /*
   * Follow-up packets driven from the remaining fuzz bytes.  Each uses a
   * freshly allocated, immediately-freed buffer, so if any dissector cached
   * a pointer into a prior packet's payload (the root-cause pattern) the
   * next ndpi_detection_process_packet / extra-packet re-entry will read
   * freed memory.  We let the fuzz bytes drive both payload content and
   * the HTTP-ish header that can seed content_line pointers.
   */
  if(size >= 4) {
    uint16_t n = 3;      /* a few re-entry packets */
    size_t off = 0;
    uint16_t i;

    for(i = 0; i < n; i++) {
      uint16_t chunk;
      unsigned char *p2;
      uint16_t l2;
      uint16_t take;

      if(off >= size)
        break;

      take = (uint16_t)((size - off > 256) ? 256 : (size - off));
      if(take == 0)
        break;

      p2 = (unsigned char *)malloc(take);
      if(p2 == NULL)
        break;
      memcpy(p2, data + off, take);

      pkt = build_tcp_packet(p2, take, 0x1234, 0x5678, &l2);
      free(p2);
      if(pkt != NULL) {
        unsigned char *owned = (unsigned char *)malloc(l2);
        if(owned != NULL) {
          memcpy(owned, pkt, l2);
          ndpi_detection_process_packet(module, flow, owned, l2, ts++, src, dst);
          free(owned);
        }
        free(pkt);
      }

      chunk = take;
      off += chunk;
    }
  }

  /* Final give-up to exercise reconcile/guess paths on the parsed state. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(module, flow, 1, &guessed);
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_flow_free(flow);
  return 0;
}
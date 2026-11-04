#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>

/* Globals expected by reader_util.h linkage (mirrors reference harness) */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

static struct ndpi_detection_module_struct *module = NULL;

static void init_once(void) {
  if(module == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    module = ndpi_init_detection_module();
    if(module == NULL)
      return;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }
}

/*
 * Build a raw IPv4 + TCP packet carrying the given payload.
 * Returns the total length written into out (caller provides a big enough buffer).
 * The IP header is placed at the start (ndpi reads flow->packet.iph = packet).
 */
static unsigned short build_ip_tcp_packet(uint8_t *out, size_t out_cap,
                                          const uint8_t *payload, size_t payload_len,
                                          uint16_t sport, uint16_t dport,
                                          uint32_t saddr, uint32_t daddr,
                                          uint32_t seq) {
  size_t ihl = 20;    /* IPv4 header without options */
  size_t thl = 20;    /* TCP header without options */
  size_t total;

  if(payload_len > 1400) payload_len = 1400;
  total = ihl + thl + payload_len;
  if(total > out_cap) return 0;

  memset(out, 0, total);

  /* IPv4 header */
  out[0] = 0x45;                      /* version 4, IHL 5 */
  out[1] = 0x00;                      /* TOS */
  out[2] = (uint8_t)((total >> 8) & 0xff);
  out[3] = (uint8_t)(total & 0xff);   /* total length */
  out[4] = 0x00; out[5] = 0x01;       /* id */
  out[6] = 0x40; out[7] = 0x00;       /* flags: DF */
  out[8] = 0x40;                      /* TTL */
  out[9] = 0x06;                      /* protocol = TCP */
  out[10] = 0x00; out[11] = 0x00;     /* checksum (ignored) */
  /* source addr */
  out[12] = (uint8_t)((saddr >> 24) & 0xff);
  out[13] = (uint8_t)((saddr >> 16) & 0xff);
  out[14] = (uint8_t)((saddr >> 8) & 0xff);
  out[15] = (uint8_t)(saddr & 0xff);
  /* dest addr */
  out[16] = (uint8_t)((daddr >> 24) & 0xff);
  out[17] = (uint8_t)((daddr >> 16) & 0xff);
  out[18] = (uint8_t)((daddr >> 8) & 0xff);
  out[19] = (uint8_t)(daddr & 0xff);

  /* TCP header at offset 20 */
  {
    uint8_t *tcp = out + ihl;
    tcp[0] = (uint8_t)((sport >> 8) & 0xff);
    tcp[1] = (uint8_t)(sport & 0xff);
    tcp[2] = (uint8_t)((dport >> 8) & 0xff);
    tcp[3] = (uint8_t)(dport & 0xff);
    /* seq */
    tcp[4] = (uint8_t)((seq >> 24) & 0xff);
    tcp[5] = (uint8_t)((seq >> 16) & 0xff);
    tcp[6] = (uint8_t)((seq >> 8) & 0xff);
    tcp[7] = (uint8_t)(seq & 0xff);
    /* ack = 0 */
    tcp[12] = (uint8_t)((thl / 4) << 4); /* data offset */
    tcp[13] = 0x18;                      /* PSH | ACK */
    tcp[14] = 0xff; tcp[15] = 0xff;      /* window */
  }

  if(payload_len > 0)
    memcpy(out + ihl + thl, payload, payload_len);

  return (unsigned short)total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct ndpi_flow_struct *flow;
  struct ndpi_id_struct *src, *dst;
  uint8_t *pktbuf;
  unsigned short pktlen;
  uint8_t ajpayload[1500];
  size_t aj_fill;
  int pkt_index;
  int num_pkts;

  if(size < 8)
    return 0;

  init_once();
  if(module == NULL)
    return 0;

  /* Allocate persistent per-flow state for this run */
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

  pktbuf = (uint8_t *)malloc(2048);
  if(pktbuf == NULL) {
    ndpi_free(src);
    ndpi_free(dst);
    ndpi_flow_free(flow);
    return 0;
  }

  /*
   * Build the AppleJuice container:
   *   payload[0..5]  = "ajprot"  (magic that selects ndpi_search_applejuice_tcp)
   *   payload[6]     = 0x0d
   *   payload[7]     = 0x0a
   * Everything after offset 8 is fuzzer-owned, letting mutations vary the
   * body that follows the magic without having to rediscover the magic.
   */
  memset(ajpayload, 0, sizeof(ajpayload));
  memcpy(ajpayload, "ajprot", 6);
  ajpayload[6] = 0x0d;
  ajpayload[7] = 0x0a;

  /* Splice fuzz bytes after the fixed magic/newline prefix. */
  aj_fill = size - 8;
  if(aj_fill > sizeof(ajpayload) - 8)
    aj_fill = sizeof(ajpayload) - 8;
  if(aj_fill > 0)
    memcpy(ajpayload + 8, data + 8, aj_fill);

  /*
   * Decide how many packets to replay through the SAME flow. The first byte
   * drives the re-entry depth so the fuzzer can exercise repeated / re-entrant
   * processing of the applejuice dissector and any extra-packet lifecycle that
   * may cache payload pointers across packets.
   */
  num_pkts = 1 + (int)(data[0] & 0x07); /* 1..8 */

  for(pkt_index = 0; pkt_index < num_pkts; pkt_index++) {
    size_t this_fill;
    const uint8_t *this_payload = ajpayload;
    size_t payload_total = 8 + aj_fill;

    /*
     * On packets after the first, let the fuzz bytes directly define a raw
     * payload (which may or may not start with the magic) so later segments
     * can diverge from the AppleJuice dialect and probe whether any residual
     * payload-pointer caching persists into later packets.
     */
    if(pkt_index > 0) {
      size_t off = (size_t)(data[1] % (size > 0 ? size : 1));
      if(off < size) {
        this_payload = data + off;
        this_fill = size - off;
        if(this_fill > sizeof(ajpayload)) this_fill = sizeof(ajpayload);
        payload_total = this_fill;
      }
    }

    pktlen = build_ip_tcp_packet(pktbuf, 2048,
                                 this_payload, payload_total,
                                 (uint16_t)(0x9000 + pkt_index), /* sport */
                                 2680,                            /* AppleJuice-ish dport */
                                 0x0a000001, 0x0a000002,
                                 0x1000 + (uint32_t)pkt_index);
    if(pktlen == 0)
      continue;

    (void)ndpi_detection_process_packet(module, flow, pktbuf, pktlen,
                                        (u_int64_t)(1000 + pkt_index),
                                        src, dst);
  }

  /* Give the dissector a chance to finalize (reaches giveup/guess paths). */
  {
    u_int8_t guessed = 0;
    (void)ndpi_detection_giveup(module, flow, 1, &guessed);
  }

  free(pktbuf);
  ndpi_free(src);
  ndpi_free(dst);
  ndpi_flow_free(flow);

  return 0;
}
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *module = NULL;

static void init_once(void) {
  if (module != NULL)
    return;
  module = ndpi_init_detection_module();
  if (module == NULL)
    return;
  NDPI_PROTOCOL_BITMASK all;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(module, &all);
  ndpi_finalize_initalization(module);
}

/* Build a minimal IPv4/UDP packet into buf, returning total length.
   payload is appended after the UDP header. */
static unsigned short build_udp_packet(uint8_t *buf, size_t bufcap,
                                       uint16_t sport, uint16_t dport,
                                       uint32_t saddr, uint32_t daddr,
                                       const uint8_t *payload, size_t plen) {
  const size_t ip_hdr_len = 20;
  const size_t udp_hdr_len = 8;
  if (bufcap < ip_hdr_len + udp_hdr_len + plen)
    plen = bufcap > (ip_hdr_len + udp_hdr_len)
             ? bufcap - ip_hdr_len - udp_hdr_len : 0;
  unsigned short total = (unsigned short)(ip_hdr_len + udp_hdr_len + plen);

  memset(buf, 0, ip_hdr_len + udp_hdr_len);

  /* IPv4 header */
  buf[0] = 0x45;                 /* version 4, IHL 5 */
  buf[1] = 0x00;                 /* tos */
  buf[2] = (uint8_t)(total >> 8);
  buf[3] = (uint8_t)(total & 0xff);
  buf[4] = 0x00; buf[5] = 0x01;  /* id */
  buf[6] = 0x40; buf[7] = 0x00;  /* flags/frag (DF) */
  buf[8] = 0x40;                 /* ttl */
  buf[9] = 0x11;                 /* protocol UDP (17) */
  buf[10] = 0x00; buf[11] = 0x00;/* checksum (ignored) */
  memcpy(&buf[12], &saddr, 4);   /* src addr */
  memcpy(&buf[16], &daddr, 4);   /* dst addr */

  /* UDP header */
  uint16_t sp = htons(sport), dp = htons(dport);
  memcpy(&buf[20], &sp, 2);
  memcpy(&buf[22], &dp, 2);
  uint16_t ulen = htons((uint16_t)(udp_hdr_len + plen));
  memcpy(&buf[24], &ulen, 2);
  buf[26] = 0x00; buf[27] = 0x00;/* udp checksum */

  if (plen > 0 && payload != NULL)
    memcpy(&buf[28], payload, plen);

  return total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if (module == NULL)
    return 0;

  /* Carve some controlling fields from the head; remainder is payload tail. */
  if (size < 16)
    return 0;

  /* The fuzzer owns timestamps and ports via leading bytes. */
  uint16_t sport = (uint16_t)(data[0] | (data[1] << 8));
  uint16_t dport = (uint16_t)(data[2] | (data[3] << 8));
  uint64_t base_tick = ((uint64_t)data[4]) |
                       ((uint64_t)data[5] << 8) |
                       ((uint64_t)data[6] << 16) |
                       ((uint64_t)data[7] << 24);

  /* number of extra packets (0..7) to re-drive through the same flow */
  unsigned nextra = data[8] & 0x07;

  const uint8_t *tail = data + 9;
  size_t tail_len = size - 9;

  /* Allocate the per-flow state the detection core needs. These are owned
     here (not the library); id structs model the reader's per-host state
     that H7 says can be purged while the flow survives. */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src = ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  if (src == NULL || dst == NULL) {
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    ndpi_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /*
   * Build a Battlefield-style UDP payload container. The Battlefield
   * dissector keys off a magic/signature in the first payload bytes
   * (e.g. "\xfe\xfe" / server list query markers). We emit a couple of
   * plausible leading magic bytes then splice the fuzzed tail so the
   * fuzzer can discover the exact signature from inside the right dialect.
   */
  uint8_t payload[1500];
  size_t pcap = sizeof(payload);
  size_t off = 0;
  /* Battlefield query magic candidates spliced in front of fuzz tail. */
  payload[off++] = 0x11;
  payload[off++] = 0x20;
  payload[off++] = 0x00;
  payload[off++] = 0x55; /* 'U' */
  payload[off++] = 0x44; /* 'D' */
  payload[off++] = 0x50; /* 'P' */
  payload[off++] = 0x45; /* 'E' */
  payload[off++] = 0x00;
  size_t copy = tail_len;
  if (copy > pcap - off)
    copy = pcap - off;
  if (copy > 0)
    memcpy(&payload[off], tail, copy);
  size_t payload_len = off + copy;

  uint32_t saddr = 0x0100000a; /* 10.0.0.1 */
  uint32_t daddr = 0x0200000a; /* 10.0.0.2 */

  uint8_t pktbuf[1600];

  /* First packet: drive the Battlefield dialect into the flow. */
  unsigned short plen = build_udp_packet(pktbuf, sizeof(pktbuf),
                                         sport, dport, saddr, daddr,
                                         payload, payload_len);

  flow->src = src;
  flow->dst = dst;

  ndpi_detection_process_packet(module, flow, pktbuf, plen,
                                base_tick, src, dst);

  /*
   * Re-drive more packets of the SAME flow, varying timestamp from the
   * fuzz-controlled base. This keeps ndpi_int_battlefield_add_connection's
   * assumption (flow->src/flow->dst still point at live id structs) under
   * test across multiple invocations, including the extra-packet path.
   */
  for (unsigned i = 0; i < nextra; i++) {
    uint64_t tick = base_tick + ((uint64_t)(i + 1) << 16);

    /* mutate the payload tail slightly per iteration so detection state
       can change (e.g. transition into add_connection on a later pkt). */
    if (payload_len > off)
      payload[off] = (uint8_t)(payload[off] + i + 1);

    plen = build_udp_packet(pktbuf, sizeof(pktbuf),
                            sport, dport, saddr, daddr,
                            payload, payload_len);

    flow->src = src;
    flow->dst = dst;

    ndpi_detection_process_packet(module, flow, pktbuf, plen,
                                  tick, src, dst);
  }

  /*
   * NEW ROUTE: call ndpi_detection_giveup on the same flow. This is a
   * public entry point not exercised by the accepted harness set; it walks
   * the flow's accumulated per-host / guessed state and can dereference
   * stale pointers held in the flow from earlier packets. Driving it after
   * the Battlefield packets probes the same persistent-flow-state root
   * cause from a different call path.
   */
  {
    u_int8_t guessed = 0;
    ndpi_protocol res = ndpi_detection_giveup(module, flow,
                                              1 /* enable_guess */,
                                              &guessed);
    (void)res;
    (void)guessed;
  }

  /* Tear down our owned state. The library does not own flow/src/dst here. */
  ndpi_free(src);
  ndpi_free(dst);
  ndpi_free(flow);

  return 0;
}
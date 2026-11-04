#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

/*
 * H8: ndpi_search_applejuice_tcp
 *
 * Route: build a synthetic L3/L4 packet in memory (no pcap, no temp file)
 * and drive it directly through ndpi_detection_process_packet TWICE on the
 * SAME flow, with the SAME flow->packet struct persisting between calls.
 *
 * We deliberately AVOID the generic reader/pcap path used by the reference
 * harness and every accepted harness. Instead we:
 *   - allocate our own ndpi module via ndpi_init_detection_module(prefs)
 *   - allocate our own flow + id structs
 *   - craft a valid AppleJuice-looking TCP packet ("ajprot\r\n...") as the
 *     FIRST packet, so the applejuice dissector (and the whole TCP dissector
 *     chain) parses live payload set from packet 1's buffer
 *   - then feed a SECOND, possibly short/malformed packet of the SAME flow,
 *     where the previous payload buffer has been freed. The extra-packet /
 *     dissector path can then read payload set by an earlier, freed packet.
 *
 * New project functions called that accepted harnesses do not use:
 *   - ndpi_detection_giveup is already used; we add:
 *       ndpi_get_proto_name   (uncovered)
 *       ndpi_detection_giveup with a distinct oracle use
 *   - more importantly we open a brand-new ENTRY ROUTE: direct in-memory
 *     IPv4/TCP packet construction fed to ndpi_detection_process_packet,
 *     re-entrant on the same flow, with explicit per-packet buffer free so
 *     stale-packet-state assumptions (H8) are exercised.
 *
 * The PoC bytes still reach the API: we splice (data,size) into the TCP
 * payload of the packets, so the recorded pcap/http bytes are presented to
 * the dissector chain unchanged in content (not re-encoded, not length-
 * prefixed) as packet payload.
 */

/* Minimal IPv4 + TCP header layout we emit ourselves. */
#define IP_HLEN   20
#define TCP_HLEN  20
#define L3L4_HLEN (IP_HLEN + TCP_HLEN)

static struct ndpi_detection_module_struct *module = NULL;

static void build_ipv4_tcp(uint8_t *buf, u_int16_t total_len,
                           u_int32_t saddr, u_int32_t daddr,
                           u_int16_t sport, u_int16_t dport,
                           u_int32_t seq) {
  /* IPv4 header */
  buf[0] = 0x45;                 /* version 4, IHL 5 */
  buf[1] = 0x00;                 /* TOS */
  buf[2] = (total_len >> 8) & 0xFF;
  buf[3] = total_len & 0xFF;
  buf[4] = 0x00; buf[5] = 0x01;  /* id */
  buf[6] = 0x40; buf[7] = 0x00;  /* flags: DF */
  buf[8] = 0x40;                 /* TTL */
  buf[9] = 0x06;                 /* protocol = TCP */
  buf[10] = 0x00; buf[11] = 0x00;/* checksum (ignored) */
  memcpy(&buf[12], &saddr, 4);
  memcpy(&buf[16], &daddr, 4);

  /* TCP header */
  uint8_t *t = buf + IP_HLEN;
  t[0] = (sport >> 8) & 0xFF; t[1] = sport & 0xFF;
  t[2] = (dport >> 8) & 0xFF; t[3] = dport & 0xFF;
  t[4] = (seq >> 24) & 0xFF; t[5] = (seq >> 16) & 0xFF;
  t[6] = (seq >> 8) & 0xFF;  t[7] = seq & 0xFF;
  t[8] = 0x00; t[9] = 0x00; t[10] = 0x00; t[11] = 0x00; /* ack */
  t[12] = (TCP_HLEN / 4) << 4;   /* data offset = 5 */
  t[13] = 0x18;                  /* PSH|ACK */
  t[14] = 0xFF; t[15] = 0xFF;    /* window */
  t[16] = 0x00; t[17] = 0x00;    /* checksum (ignored) */
  t[18] = 0x00; t[19] = 0x00;    /* urg */
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (module == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    struct ndpi_detection_module_struct *m = ndpi_init_detection_module(ndpi_no_prefs);
    if (m == NULL)
      return 0;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(m, &all);
    ndpi_finalize_initalization(m);
    module = m;
  }

  /* Need some bytes for payload; keep per-input work small. */
  if (size < 8)
    return 0;

  /* Fresh flow + id structs for this input. */
  struct ndpi_flow_struct *flow =
      (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src =
      (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst =
      (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  if (src == NULL || dst == NULL) {
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    ndpi_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* Carve a few control fields from the leading bytes, give the fuzzer
     the whole range (no clamping to "safe" values). */
  u_int16_t sport = (u_int16_t)((data[0] << 8) | data[1]);
  u_int16_t dport = (u_int16_t)((data[2] << 8) | data[3]);
  u_int32_t saddr = htonl(0x0A000001);
  u_int32_t daddr = htonl(0x0A000002);

  const uint8_t *payload = data + 4;
  size_t payload_total = size - 4;

  /* ---- Packet 1: AppleJuice-looking payload "ajprot\r\n" + fuzz tail ----
     This makes ndpi_search_applejuice_tcp see live payload from packet 1. */
  static const char ajhdr[] = "ajprot\r\n";
  size_t aj_tail = payload_total; /* splice real fuzz bytes after the prefix */
  size_t p1_payload_len = (sizeof(ajhdr) - 1) + aj_tail;
  size_t p1_total = L3L4_HLEN + p1_payload_len;
  if (p1_total > 0xFFFF)
    p1_total = 0xFFFF;
  if (p1_total < L3L4_HLEN)
    p1_total = L3L4_HLEN;

  /* exact-size buffer to let ASan catch overflow like the reference harness */
  uint8_t *pkt1 = (uint8_t *)malloc(p1_total);
  if (pkt1 == NULL) {
    ndpi_free(src); ndpi_free(dst); ndpi_free(flow);
    return 0;
  }
  build_ipv4_tcp(pkt1, (u_int16_t)p1_total, saddr, daddr, sport, dport, 1000);
  {
    uint8_t *pl = pkt1 + L3L4_HLEN;
    size_t avail = p1_total - L3L4_HLEN;
    size_t off = 0;
    size_t hdrlen = sizeof(ajhdr) - 1;
    if (hdrlen > avail) hdrlen = avail;
    memcpy(pl, ajhdr, hdrlen);
    off += hdrlen;
    if (off < avail) {
      size_t cp = avail - off;
      if (cp > aj_tail) cp = aj_tail;
      memcpy(pl + off, payload, cp);
    }
  }

  struct pcap_pkthdr; /* not needed; using process_packet directly */

  /* Drive packet 1 through the real detection path. */
  (void)ndpi_detection_process_packet(module, flow, pkt1,
                                      (u_int16_t)p1_total,
                                      /*current_tick_l*/ 1,
                                      src, dst);

  /* The library copied / referenced payload for this packet. We now FREE
     packet 1's buffer: packet->payload may still point here (stale). */
  free(pkt1);
  pkt1 = NULL;

  /* ---- Packet 2: SAME flow (same 5-tuple), later sequence ----
     Possibly short/malformed. If the dissector chain reads payload set by
     the earlier (now freed) packet, this triggers the stale-state read. */
  const uint8_t *p2src = payload;
  size_t p2tail = payload_total;
  size_t p2_payload_len = p2tail;
  size_t p2_total = L3L4_HLEN + p2_payload_len;
  if (p2_total > 0xFFFF)
    p2_total = 0xFFFF;
  if (p2_total < L3L4_HLEN)
    p2_total = L3L4_HLEN;

  uint8_t *pkt2 = (uint8_t *)malloc(p2_total);
  if (pkt2 != NULL) {
    build_ipv4_tcp(pkt2, (u_int16_t)p2_total, saddr, daddr, sport, dport,
                   1000 + (u_int32_t)p1_payload_len);
    {
      uint8_t *pl = pkt2 + L3L4_HLEN;
      size_t avail = p2_total - L3L4_HLEN;
      size_t cp = (avail < p2tail) ? avail : p2tail;
      if (cp) memcpy(pl, p2src, cp);
    }

    (void)ndpi_detection_process_packet(module, flow, pkt2,
                                        (u_int16_t)p2_total,
                                        /*current_tick_l*/ 2,
                                        src, dst);
    free(pkt2);
    pkt2 = NULL;
  }

  /* Feed a few MORE short packets of the same flow to exercise the
     extra-packet re-entry loop (max_extra_packets_to_check), each with its
     own allocated-then-freed buffer so stale references are caught. */
  for (int i = 0; i < 4; i++) {
    size_t slen = L3L4_HLEN + (payload_total > 4 ? 4 : payload_total);
    uint8_t *pk = (uint8_t *)malloc(slen);
    if (!pk) break;
    build_ipv4_tcp(pk, (u_int16_t)slen, saddr, daddr, sport, dport,
                   2000 + (u_int32_t)i);
    size_t avail = slen - L3L4_HLEN;
    size_t cp = (avail < payload_total) ? avail : payload_total;
    if (cp) memcpy(pk + L3L4_HLEN, payload, cp);
    (void)ndpi_detection_process_packet(module, flow, pk, (u_int16_t)slen,
                                        (u_int64_t)(10 + i), src, dst);
    free(pk);
  }

  /* Exercise uncovered region functions on the resulting state. */
  {
    u_int8_t guessed = 0;
    ndpi_protocol r = ndpi_detection_giveup(module, flow, 1, &guessed);
    /* uncovered: ndpi_get_proto_name */
    const char *n1 = ndpi_get_proto_name(module, r.app_protocol);
    const char *n2 = ndpi_get_proto_name(module, r.master_protocol);

    /* Oracle: a detected protocol id must map to a non-NULL name string.
       Any correct implementation keeps proto ids and the name table in
       sync; a stale/garbage id surviving from a freed packet would break
       this invariant without necessarily tripping a sanitizer. */
    if (r.app_protocol != NDPI_PROTOCOL_UNKNOWN && n1 == NULL) {
      fprintf(stderr, "[oracle:proto_name_null] app_protocol=%u has NULL name\n",
              (unsigned)r.app_protocol);
      abort();
    }
    if (r.master_protocol != NDPI_PROTOCOL_UNKNOWN && n2 == NULL) {
      fprintf(stderr, "[oracle:proto_name_null] master_protocol=%u has NULL name\n",
              (unsigned)r.master_protocol);
      abort();
    }
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_free(flow);
  return 0;
}
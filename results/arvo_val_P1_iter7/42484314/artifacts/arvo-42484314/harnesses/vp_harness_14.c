#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

/* globals the reader_util translation unit would normally define; harmless here */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;

static struct ndpi_detection_module_struct *module = NULL;

/* Build a minimal IPv4 + TCP packet into out[], return total length.
   payload copied after headers. Caller sizes out big enough. */
static unsigned short build_tcp_packet(uint8_t *out, unsigned cap,
                                       uint32_t saddr, uint32_t daddr,
                                       uint16_t sport, uint16_t dport,
                                       uint32_t seq,
                                       const uint8_t *payload, unsigned payload_len) {
  unsigned ihl = 20, tcphl = 20;
  unsigned total = ihl + tcphl + payload_len;
  if(total > cap) {
    if(cap < ihl + tcphl) return 0;
    payload_len = cap - ihl - tcphl;
    total = ihl + tcphl + payload_len;
  }
  memset(out, 0, ihl + tcphl);

  /* IPv4 header */
  out[0] = 0x45;                 /* version 4, IHL 5 */
  out[1] = 0x00;                 /* TOS */
  out[2] = (total >> 8) & 0xff;  /* total length */
  out[3] = total & 0xff;
  out[4] = 0x00; out[5] = 0x01;  /* id */
  out[6] = 0x40; out[7] = 0x00;  /* flags/frag: DF */
  out[8] = 0x40;                 /* TTL */
  out[9] = 0x06;                 /* protocol = TCP */
  /* checksum left 0 (ndpi does not verify) */
  {
    uint32_t s = htonl(saddr), d = htonl(daddr);
    memcpy(&out[12], &s, 4);
    memcpy(&out[16], &d, 4);
  }

  /* TCP header */
  {
    uint16_t sp = htons(sport), dp = htons(dport);
    uint32_t sq = htonl(seq);
    memcpy(&out[ihl + 0], &sp, 2);
    memcpy(&out[ihl + 2], &dp, 2);
    memcpy(&out[ihl + 4], &sq, 4);
    /* ack number 0 */
    out[ihl + 12] = (tcphl / 4) << 4; /* data offset */
    out[ihl + 13] = 0x18;             /* PSH|ACK */
    out[ihl + 14] = 0xff; out[ihl + 15] = 0xff; /* window */
  }

  if(payload_len && payload)
    memcpy(out + ihl + tcphl, payload, payload_len);

  return (unsigned short)total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if(size < 8) return 0;

  if(module == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    module = ndpi_init_detection_module();
    if(module == NULL) return 0;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }

  /* Carve controlling fields from the fuzz bytes (give libFuzzer the whole range). */
  uint16_t sport = (uint16_t)((data[0] << 8) | data[1]);
  uint16_t dport = (uint16_t)((data[2] << 8) | data[3]);
  /* second-packet length control: how many payload bytes the follow-up carries.
     Let it reach the "short/malformed packet follows a valid one" variant. */
  unsigned second_payload_len = data[4];           /* 0..255, unclamped */
  unsigned which_short = data[5] & 0x3;            /* how to malform follow-up */
  (void)which_short;

  const uint8_t *rest = data + 6;
  size_t rest_len = size - 6;

  /* Fixed 5-tuple so both packets land in one flow. */
  uint32_t saddr = 0x0a000001, daddr = 0x0a000002;
  if(sport == 0) sport = 1024;
  if(dport == 0) dport = 9854; /* applejuice-ish; exact value not required */

  /* Persistent flow + id structs reused across the two packets. */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if(flow == NULL) return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src = ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  if(src == NULL || dst == NULL) {
    if(src) ndpi_free(src);
    if(dst) ndpi_free(dst);
    ndpi_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* ---- Packet 1: the valid AppleJuice handshake "ajprot\r\n..." ----
     This sets the flow's packet state and may detect AppleJuice, which then
     routes later packets through the extra-packet re-entry path. */
  {
    uint8_t ajpayload[64];
    unsigned ajlen;
    memcpy(ajpayload, "ajprot\r\n", 8);
    /* splice some fuzz bytes after the fixed prefix */
    ajlen = 8;
    {
      unsigned take = rest_len < 40 ? (unsigned)rest_len : 40;
      memcpy(ajpayload + 8, rest, take);
      ajlen += take;
    }

    uint8_t *p1 = malloc(20 + 20 + ajlen);
    if(p1) {
      unsigned short plen = build_tcp_packet(p1, 20 + 20 + ajlen,
                                             saddr, daddr, sport, dport,
                                             1000, ajpayload, ajlen);
      if(plen >= 20) {
        /* exact-size copy to expose overflows */
        uint8_t *chk = malloc(plen);
        if(chk) {
          memcpy(chk, p1, plen);
          ndpi_detection_process_packet(module, flow, chk, plen,
                                         (u_int64_t)1, src, dst);
          free(chk);
        }
      }
      free(p1);
    }
  }

  /* ---- Packet 2: short / malformed follow-up in the SAME flow ----
     The fuzzer owns second_payload_len; it can be tiny or zero, which is the
     "short packet follows a valid one" variant. We re-enter with the same
     flow/src/dst so stale packet state from packet 1 is in play. */
  {
    uint8_t spayload[256];
    unsigned slen = second_payload_len > sizeof(spayload) ? sizeof(spayload)
                                                          : second_payload_len;
    /* fill payload from the tail of the fuzz bytes */
    unsigned off = 40;
    for(unsigned i = 0; i < slen; i++) {
      spayload[i] = (off + i < rest_len) ? rest[off + i] : (uint8_t)i;
    }
    /* Optionally make it look like a fresh "ajprot" but truncated so the
       >7 length gate in ndpi_search_applejuice_tcp is on the boundary. */
    if(which_short == 1 && slen >= 6) memcpy(spayload, "ajprot", 6);

    uint8_t *p2 = malloc(20 + 20 + slen + 4);
    if(p2) {
      unsigned short plen = build_tcp_packet(p2, 20 + 20 + slen,
                                             saddr, daddr, sport, dport,
                                             1000 + 8 + 32, spayload, slen);
      if(plen >= 20) {
        uint8_t *chk = malloc(plen);
        if(chk) {
          memcpy(chk, p2, plen);
          ndpi_detection_process_packet(module, flow, chk, plen,
                                         (u_int64_t)2, src, dst);
          free(chk);
        }
      }
      free(p2);
    }
  }

  /* A third, deliberately very short extra packet: exercises the
     ndpi_process_extra_packet path where packetlen may be < 20 or just above,
     with the flow's packet->payload still referencing earlier state. */
  {
    uint8_t tiny[24];
    unsigned short plen = build_tcp_packet(tiny, sizeof(tiny),
                                           saddr, daddr, sport, dport,
                                           1040, NULL, 0);
    if(plen >= 20) {
      /* truncate below some thresholds using a fuzz-controlled chop */
      unsigned chop = data[6 % size] & 0x7; /* 0..7 */
      unsigned short use = plen > chop ? (unsigned short)(plen - chop) : plen;
      uint8_t *chk = malloc(use ? use : 1);
      if(chk) {
        memcpy(chk, tiny, use);
        ndpi_detection_process_packet(module, flow, chk, use,
                                       (u_int64_t)3, src, dst);
        free(chk);
      }
    }
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_free(flow);

  return 0;
}
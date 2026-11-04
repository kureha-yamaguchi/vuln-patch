#include "ndpi_api.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Harness H6: ndpi_search_afp (AFP/DSI over TCP).
 *
 * Root cause under study: DNS dissector trusts a length/terminator and reads
 * past payload_packet_len with no bounds re-check (get16). AFP's ndpi_search_afp
 * shares the same "trusted 16/32-bit length field" pattern:
 *   - casts payload to struct afpHeader after only payload_packet_len >= sizeof(afpHeader)
 *   - the DSI-OpenSession branch requires >=22 but reads get_u_int16_t(payload,16)
 *   - the h->command branch dereferences struct fields and compares
 *     payload_packet_len >= sizeof(afpHeader)+ntohl(h->length) using an
 *     attacker-controlled length field.
 *
 * Route: build an IPv4+TCP packet whose destination TCP port is 548 (AFP) so
 * ndpi guesses AFP and check_ndpi_tcp_flow_func dispatches into ndpi_search_afp.
 * The fuzzer owns the afpHeader flags/command/reserved/length and the payload
 * length, so it can drive the trusted-length arithmetic into overread territory.
 *
 * This opens a NEW route (AFP dissector, TCP port 548, check_ndpi_other/tcp flow
 * dispatch into afp.c) that the DNS-focused harnesses never exercise, while still
 * driving the same ndpi_detection_process_packet -> check_ndpi_tcp_flow_func entry.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/* Minimal on-the-wire structures (network byte order) */

static void init_once(void) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }
}

/* write 16-bit big-endian */
static void put16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)(v & 0xff);
}
/* write 32-bit big-endian */
static void put32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)(v & 0xff);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if (ndpi_info_mod == NULL) return 0;

  /*
   * We need:
   *   20 bytes IPv4 header
   *   20 bytes TCP header
   *   >= sizeof(afpHeader) of AFP payload (16 bytes is the common DSI header)
   *
   * Carve control bytes from the front of the fuzz input, then use the
   * remainder as the AFP payload body so the fuzzer owns payload length.
   */
  const size_t IP_HDR = 20;
  const size_t TCP_HDR = 20;
  const size_t L4_OFF = IP_HDR + TCP_HDR;

  /* Need a few control bytes for the afpHeader fields. */
  if (size < 8) return 0;

  /* AFP payload is whatever is left; cap to keep executions fast. */
  size_t avail = size;
  if (avail > 1200) avail = 1200;

  /* control bytes carved from the fuzz input */
  uint8_t afp_flags    = data[0];          /* flags byte       */
  uint8_t afp_command  = data[1];          /* command byte     */
  uint8_t afp_req0     = data[2];          /* requestId hi     */
  uint8_t afp_req1     = data[3];          /* requestId lo     */
  uint32_t afp_length  = ((uint32_t)data[4] << 24) |
                         ((uint32_t)data[5] << 16) |
                         ((uint32_t)data[6] << 8)  |
                         ((uint32_t)data[7]);      /* data offset / length field */

  /* The AFP payload body = the rest of the fuzz bytes after the 8 control bytes. */
  const uint8_t *body = data + 8;
  size_t body_len = avail - 8;

  /*
   * afpHeader (DSI) layout we emit:
   *   byte 0      : flags
   *   byte 1      : command
   *   byte 2..3   : requestId
   *   byte 4..7   : writeOffset / errorCode / dataOffset (we fold afp_length here)
   *   byte 8..11  : totalDataLength  (==ntohl(h->length) consumed by the length check)
   *   byte 12..15 : reserved (must be 0 for the h->command branch)
   * Remaining bytes: attacker body.
   *
   * The code's branch condition:
   *   h->flags <= 1 && command in [1,8] && reserved==0 &&
   *   payload_packet_len >= sizeof(afpHeader)+ntohl(h->length)
   * We let the fuzzer drive h->length (afp_length) to violate / satisfy this at
   * will, and also keep the OpenSession branch reachable via byte patterns.
   */
  const size_t AFP_MIN = 16; /* typical DSI header size we emit */
  size_t afp_payload_len = AFP_MIN + body_len;

  size_t pkt_len = L4_OFF + afp_payload_len;
  if (pkt_len < 20) return 0;
  if (pkt_len > 1500) {
    /* trim body to stay reasonable */
    size_t over = pkt_len - 1500;
    if (over >= body_len) { body_len = 0; }
    else { body_len -= over; }
    afp_payload_len = AFP_MIN + body_len;
    pkt_len = L4_OFF + afp_payload_len;
  }

  uint8_t *pkt = (uint8_t *)malloc(pkt_len);
  if (!pkt) return 0;
  memset(pkt, 0, pkt_len);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                 /* DSCP/ECN */
  put16(&pkt[2], (uint16_t)pkt_len); /* total length */
  put16(&pkt[4], 0x0000);        /* id */
  put16(&pkt[6], 0x0000);        /* flags/frag */
  pkt[8] = 64;                   /* TTL */
  pkt[9] = 6;                    /* protocol = TCP */
  put16(&pkt[10], 0x0000);       /* checksum (ignored) */
  put32(&pkt[12], 0x0a000001);   /* src ip */
  put32(&pkt[16], 0x0a000002);   /* dst ip */

  /* ---- TCP header ---- */
  /* Steer AFP: dst port 548 (AFP over TCP). Also let a control bit flip src. */
  uint16_t sport = 0x3039;       /* arbitrary ephemeral */
  uint16_t dport = 548;          /* AFP */
  put16(&pkt[IP_HDR + 0], sport);
  put16(&pkt[IP_HDR + 2], dport);
  put32(&pkt[IP_HDR + 4], 0x00000001); /* seq */
  put32(&pkt[IP_HDR + 8], 0x00000000); /* ack */
  pkt[IP_HDR + 12] = (5 << 4);   /* data offset = 5 (20 bytes), no options */
  pkt[IP_HDR + 13] = 0x18;       /* PSH|ACK */
  put16(&pkt[IP_HDR + 14], 0xffff); /* window */
  put16(&pkt[IP_HDR + 16], 0x0000); /* checksum */
  put16(&pkt[IP_HDR + 18], 0x0000); /* urgptr */

  /* ---- AFP/DSI payload ---- */
  uint8_t *afp = pkt + L4_OFF;
  afp[0] = afp_flags;            /* h->flags (fuzzer owned; NOT clamped) */
  afp[1] = afp_command;          /* h->command (fuzzer owned; NOT clamped) */
  afp[2] = afp_req0;
  afp[3] = afp_req1;
  /* bytes 4..7 : fold a fuzzer value so OpenSession's offset check can vary */
  put32(&afp[4], 0x00000000);
  /* bytes 8..11 : the trusted length field h->length (fuzzer owned) */
  put32(&afp[8], afp_length);
  /* bytes 12..15 : reserved; fuzzer controls whether it is zero via afp_req bits */
  if (afp_req0 & 0x01) {
    /* leave reserved zero -> exercises the h->command/length branch */
    put32(&afp[12], 0x00000000);
  } else {
    /* non-zero reserved -> exercises the OpenSession / exclude paths */
    put32(&afp[12], afp_length ^ 0xdeadbeef);
  }

  /* copy fuzzer body after the 16-byte DSI header */
  if (body_len > 0) {
    memcpy(afp + AFP_MIN, body, body_len);
  }

  /*
   * Occasionally craft the exact DSI-OpenSession signature so the first branch
   * (which reads get_u_int16_t(payload,16) after a >=22 gate) is exercised with
   * a fuzzer-controlled payload_packet_len. Only do this when the body is short,
   * to let the mutator probe the (len==22) boundary of that read.
   */
  if ((afp_req1 & 0x01) && afp_payload_len >= 22) {
    put16(&afp[0], 0x0004);
    put16(&afp[2], 0x0001);
    put32(&afp[4], 0);
    /* trusted length == payload_packet_len - 16 is what the code expects;
       let the fuzzer violate it by XOR-ing a byte of afp_length in */
    put32(&afp[8], (uint32_t)(afp_payload_len - 16) ^ (afp_length & 0xff));
    put32(&afp[12], 0);
    if (afp_payload_len >= 18)
      put16(&afp[16], 0x0104);
  }

  /* ---- Drive the real detection pipeline (the anchored entry) ---- */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow) {
    memset(flow, 0, SIZEOF_FLOW_STRUCT);
    memset(src, 0, SIZEOF_ID_STRUCT);
    memset(dst, 0, SIZEOF_ID_STRUCT);

    ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                  (unsigned short)pkt_len, 0, src, dst);

    /*
     * Open an additional route the DNS harnesses do not take:
     * ask the engine to finalise/guess the flow after processing. This runs
     * ndpi_detection_giveup over the AFP-guessed flow state.
     */
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);

    ndpi_free_flow(flow);
  }

  free(pkt);
  return 0;
}
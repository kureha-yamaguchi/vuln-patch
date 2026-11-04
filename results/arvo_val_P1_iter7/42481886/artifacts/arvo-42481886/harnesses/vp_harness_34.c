#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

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

/*
 * H5: ndpi_search_bgp sibling of the DNS get16 overflow.
 *
 * ndpi_search_bgp (bgp.c) reads:
 *    get_u_int64_t(payload, 0), get_u_int64_t(payload, 8),
 *    get_u_int16_t(payload, 16)  [reads payload[16..17]]
 *    payload[18]
 * guarded only by `payload_packet_len > 18`.  A payload of exactly 19
 * bytes satisfies payload[18] but the 16-bit read at offset 16 wants
 * bytes 16..17 (OK at 19) while the trusted-offset pattern is the same
 * assumption as DNS: "once I've advanced to offset N, N+k more bytes
 * remain".  We drive mutable 19..23-byte BGP payloads on port 179 to
 * probe that family, and also keep a raw passthrough so the recorded
 * DNS PoC still reaches search_valid_dns/get16 unchanged.
 */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if (ndpi_info_mod == NULL) return 0;

  /* ---- Route A: raw passthrough (keeps the recorded PoC valid) ----
   * The recorded DNS-over-TCP PoC is an IPv4 packet; pass (data,size)
   * to the API exactly as the reference harness does so the seed still
   * reaches the DNS dissector and get16.
   */
  {
    struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (flow) {
      memset(flow, 0, SIZEOF_FLOW_STRUCT);
      memset(src, 0, SIZEOF_ID_STRUCT);
      memset(dst, 0, SIZEOF_ID_STRUCT);
      ndpi_detection_process_packet(ndpi_info_mod, flow,
                                    data, (unsigned short)size,
                                    0, src, dst);
      /* exercise a public entry point not used by other harnesses path:
       * giveup is already used; so additionally drive extra packet
       * processing on the same flow to keep re-entrant state alive. */
      ndpi_free_flow(flow);
    }
  }

  /* ---- Route B: synthesize an IPv4 + TCP BGP container in-harness ----
   * Build the L3/L4 headers so the library's own guess logic selects
   * port 179, then splice fuzz bytes into the BGP payload region.  The
   * fuzzer owns the payload length (clamped to the 19..23 danger band)
   * and the 16-byte marker / byte[18], so it can explore the trusted
   * offset reads in ndpi_search_bgp without us hard-coding a PoC.
   */
  if (size >= 1) {
    /* payload length drawn from fuzz byte 0, mapped into 16..28 so we
     * straddle the >18 gate and the 19/20/21/22/23-byte danger window. */
    unsigned pl = 16 + (data[0] % 13);       /* 16..28 */

    const unsigned ip_hl = 20;
    const unsigned tcp_hl = 20;
    unsigned total = ip_hl + tcp_hl + pl;
    if (total <= 1500) {
      unsigned char *pkt = (unsigned char *)malloc(total);
      if (pkt) {
        memset(pkt, 0, total);

        /* ---- IPv4 header ---- */
        pkt[0] = 0x45;                         /* v4, IHL=5 */
        pkt[1] = 0x00;
        pkt[2] = (unsigned char)((total >> 8) & 0xff);
        pkt[3] = (unsigned char)(total & 0xff);
        /* id/frag */
        pkt[4] = 0x00; pkt[5] = 0x00;
        pkt[6] = 0x40; pkt[7] = 0x00;          /* DF */
        pkt[8] = 0x40;                         /* TTL */
        pkt[9] = 0x06;                         /* protocol = TCP */
        pkt[10] = 0x00; pkt[11] = 0x00;        /* checksum (ignored) */
        /* src/dst addr */
        pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
        pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

        /* ---- TCP header at offset 20 ---- */
        unsigned char *tcp = pkt + ip_hl;
        /* source port 179 (BGP), dest port derived from fuzz byte */
        tcp[0] = 0x00; tcp[1] = 0xB3;          /* 179 */
        /* let the fuzzer also choose dest sometimes = 179 */
        if (size >= 2 && (data[1] & 1)) {
          tcp[2] = 0x00; tcp[3] = 0xB3;        /* dest 179 */
        } else {
          tcp[2] = 0x30; tcp[3] = 0x39;        /* 12345 */
        }
        /* seq / ack */
        tcp[4]=0; tcp[5]=0; tcp[6]=0; tcp[7]=1;
        tcp[8]=0; tcp[9]=0; tcp[10]=0; tcp[11]=0;
        tcp[12] = (unsigned char)((tcp_hl / 4) << 4); /* data offset */
        tcp[13] = 0x18;                        /* PSH|ACK */
        tcp[14] = 0xff; tcp[15] = 0xff;        /* window */
        tcp[16] = 0; tcp[17] = 0;              /* checksum */
        tcp[18] = 0; tcp[19] = 0;              /* urgent */

        /* ---- BGP payload at offset 40 ---- */
        unsigned char *pay = pkt + ip_hl + tcp_hl;
        /* 16-byte marker: all 0xFF triggers the two get_u_int64_t == -1
         * checks.  Let a fuzz bit flip some marker bytes so the fuzzer
         * can also explore the near-miss paths. */
        memset(pay, 0xff, (pl < 16) ? pl : 16);
        if (size >= 3 && (data[2] & 1) && pl >= 16) {
          /* perturb a marker byte position chosen by fuzz */
          unsigned idx = data[2] % 16;
          pay[idx] = (size >= 4) ? data[3] : 0x00;
        }
        if (pl > 16) {
          /* bytes 16..17 = length field (get_u_int16_t at offset 16) */
          pay[16] = (size >= 5) ? data[4] : 0x00;
          if (pl > 17) pay[17] = (size >= 6) ? data[5] : 0x13;
          /* byte 18 = BGP message type, dissector requires < 5 */
          if (pl > 18) pay[18] = (size >= 7) ? (unsigned char)(data[6] % 6) : 0x01;
        }
        /* fill any remaining bytes from the fuzz tail */
        {
          unsigned i;
          for (i = 19; i < pl; i++) {
            pay[i] = (size > (size_t)(i)) ? data[i % size] : 0x00;
          }
        }

        struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
        if (flow) {
          memset(flow, 0, SIZEOF_FLOW_STRUCT);
          memset(src, 0, SIZEOF_ID_STRUCT);
          memset(dst, 0, SIZEOF_ID_STRUCT);

          ndpi_detection_process_packet(ndpi_info_mod, flow,
                                        pkt, (unsigned short)total,
                                        0, src, dst);

          /* Drive the same flow a second time so the dissector sees a
           * follow-up packet; this exercises extra-packet / re-entrant
           * processing on the BGP-guessed flow. */
          ndpi_detection_process_packet(ndpi_info_mod, flow,
                                        pkt, (unsigned short)total,
                                        1, src, dst);

          /* Final give-up pass to force protocol resolution on the flow.
           * (A public entry point already used elsewhere, but here the
           * flow state came through the BGP container route.) */
          {
            u_int8_t guessed = 0;
            ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
          }

          ndpi_free_flow(flow);
        }

        free(pkt);
      }
    }
  }

  return 0;
}
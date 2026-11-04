#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

/* H5: ndpi_search_bgp — BGP over TCP to port 179, parallel site in the
 * same check_ndpi_tcp_flow_func callback table as the DNS crash. The
 * root cause is the trusted fixed-offset reads: ndpi_search_bgp reads
 * get_u_int64_t at offsets 0,8,16 and payload[18] guarded only by
 * payload_packet_len > 18, so a payload of 19..23 bytes can be short of
 * the 24 bytes the 64-bit read at offset 16 needs.
 *
 * We keep the reference harness's exact byte-to-API mapping: the fuzz
 * bytes are handed straight to ndpi_detection_process_packet as the raw
 * packet (no prefix, no re-encoding), so the recorded PoC still reaches
 * the DNS site unchanged. Around that anchor we additionally drive the
 * same flow through ndpi_detection_giveup, opening a new route into the
 * region that the accepted harnesses did not take for this path.
 */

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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if (ndpi_info_mod == NULL || src == NULL || dst == NULL)
    return 0;

  /* ---- Anchor: feed the raw bytes through exactly like the reference
   * harness, so the recorded PoC still reaches the DNS crash site. ---- */
  {
    struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (flow) {
      memset(flow, 0, SIZEOF_FLOW_STRUCT);
      memset(src, 0, SIZEOF_ID_STRUCT);
      memset(dst, 0, SIZEOF_ID_STRUCT);
      ndpi_detection_process_packet(ndpi_info_mod, flow, data,
                                    (unsigned short)size, 0, src, dst);
      /* New route into the region: drive the same parsed flow through
       * ndpi_detection_giveup before teardown. */
      {
        u_int8_t guessed = 0;
        ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
      }
      ndpi_free_flow(flow);
    }
  }

  /* ---- Explore: build an IPv4+TCP BGP container from the fuzz bytes so
   * the fuzzer starts inside the BGP dialect and can drive the short
   * fixed-offset reads in ndpi_search_bgp. We carve the length and the
   * BGP body from the fuzz input and do NOT clamp the controlling
   * fields (packet length, bgp length byte, marker). ---- */
  {
    /* IPv4(20) + TCP(20) + BGP payload (variable). Keep it small/fast. */
    unsigned char pkt[128];
    size_t ihl = 20, tcphl = 20;
    size_t hdr = ihl + tcphl;

    /* BGP payload length driven by fuzzer: 17..23 to straddle the
     * payload_packet_len>18 guard and the 24-byte read at offset 16. */
    size_t bgp_len = 17;
    if (size >= 1)
      bgp_len = 17 + (data[0] % 7); /* 17..23 */

    if (hdr + bgp_len <= sizeof(pkt)) {
      size_t total = hdr + bgp_len;
      memset(pkt, 0, sizeof(pkt));

      /* --- IPv4 header --- */
      pkt[0] = 0x45;                     /* version 4, IHL 5 (20 bytes) */
      pkt[1] = 0x00;
      pkt[2] = (unsigned char)((total >> 8) & 0xff); /* total length hi */
      pkt[3] = (unsigned char)(total & 0xff);        /* total length lo */
      pkt[9] = 6;                        /* protocol = TCP */
      /* addrs left zero */

      /* --- TCP header at offset 20 --- */
      /* source/dest port 179 (BGP). Port 179 = 0x00B3 */
      pkt[ihl + 0] = 0x00;              /* src port hi */
      pkt[ihl + 1] = 0xB3;             /* src port lo = 179 */
      pkt[ihl + 2] = 0x00;             /* dst port hi */
      pkt[ihl + 3] = 0xB3;            /* dst port lo = 179 */
      /* data offset: 5 (20-byte TCP header) in high nibble of byte 12 */
      pkt[ihl + 12] = 0x50;

      /* --- BGP payload --- */
      /* 16-byte marker of 0xFF so get_u_int64_t at 0 and 8 match. */
      {
        size_t i;
        for (i = 0; i < 16 && i < bgp_len; i++)
          pkt[hdr + i] = 0xFF;
        /* bytes 16,17 = length field; byte 18 = type. Let the fuzzer
         * own these so the trusted length/type reads are exercised. */
        if (bgp_len > 16 && size > 1)
          pkt[hdr + 16] = data[1 % size];
        if (bgp_len > 17 && size > 2)
          pkt[hdr + 17] = data[2 % size];
        if (bgp_len > 18 && size > 3)
          pkt[hdr + 18] = data[3 % size];
        /* remaining BGP bytes from fuzz input tail */
        for (i = 19; i < bgp_len; i++) {
          if (size > 0)
            pkt[hdr + i] = data[i % size];
        }
      }

      {
        struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
        if (flow) {
          memset(flow, 0, SIZEOF_FLOW_STRUCT);
          memset(src, 0, SIZEOF_ID_STRUCT);
          memset(dst, 0, SIZEOF_ID_STRUCT);
          ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                        (unsigned short)total, 0, src, dst);
          {
            u_int8_t guessed = 0;
            ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
          }
          ndpi_free_flow(flow);
        }
      }
    }
  }

  return 0;
}
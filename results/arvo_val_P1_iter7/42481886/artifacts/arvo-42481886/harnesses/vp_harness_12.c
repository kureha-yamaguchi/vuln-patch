#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /*
   * EXPLORATION ROUTE (H5: ndpi_search_bgp over TCP to port 179).
   * Build an IPv4 + TCP container in-harness so the library starts inside
   * the BGP dialect: payload begins with the 16x0xFF BGP marker, then a
   * length field at offset 16 and a type byte at offset 18. The fuzzer owns
   * the payload length (19..23 region exercises the exact boundary where the
   * 64-bit reads at offset 16 need 24 bytes while payload_packet_len>18
   * only guarantees index 18) and the marker/length/type bytes.
   *
   * We run this crafted BGP packet through the real public API FIRST so that
   * on the fixed build the new route is genuinely explored, then we replay
   * the untouched (data,size) bytes the way the reference harness does so the
   * recorded DNS PoC still reaches get16.
   */
  if (size >= 1) {
    /* Carve a BGP TCP payload length from the first byte, kept in the
       sensitive 19..40 window around the trusted-offset read boundary. */
    unsigned bgp_payload_len = 19 + (data[0] % 22); /* 19..40 */

    unsigned ip_hdr = 20;
    unsigned tcp_hdr = 20;
    unsigned total = ip_hdr + tcp_hdr + bgp_payload_len;

    unsigned char *pkt = (unsigned char *)malloc(total);
    if (pkt) {
      memset(pkt, 0, total);

      /* ---- IPv4 header ---- */
      pkt[0] = 0x45;                 /* version 4, IHL 5 */
      pkt[1] = 0x00;                 /* tos */
      pkt[2] = (total >> 8) & 0xff;  /* total length hi */
      pkt[3] = total & 0xff;         /* total length lo */
      pkt[4] = 0x00; pkt[5] = 0x00;  /* id */
      pkt[6] = 0x40; pkt[7] = 0x00;  /* flags/frag (DF) */
      pkt[8] = 0x40;                 /* ttl */
      pkt[9] = 0x06;                 /* protocol = TCP */
      pkt[10] = 0x00; pkt[11] = 0x00;/* checksum (ignored) */
      /* src/dst IP */
      pkt[12] = 0x0a; pkt[13] = 0x00; pkt[14] = 0x00; pkt[15] = 0x01;
      pkt[16] = 0x0a; pkt[17] = 0x00; pkt[18] = 0x00; pkt[19] = 0x02;

      /* ---- TCP header ---- */
      unsigned t = ip_hdr;
      /* source port = 179 (BGP) so the source==bgp_port branch hits */
      pkt[t + 0] = 0x00; pkt[t + 1] = 0xB3;   /* sport 179 */
      /* dest port also 179 to be safe on either compare */
      pkt[t + 2] = 0x00; pkt[t + 3] = 0xB3;   /* dport 179 */
      /* seq */
      pkt[t + 4] = 0x00; pkt[t + 5] = 0x00; pkt[t + 6] = 0x00; pkt[t + 7] = 0x01;
      /* ack */
      pkt[t + 8] = 0x00; pkt[t + 9] = 0x00; pkt[t + 10] = 0x00; pkt[t + 11] = 0x00;
      pkt[t + 12] = (tcp_hdr / 4) << 4;       /* data offset = 5 (20 bytes) */
      pkt[t + 13] = 0x18;                     /* PSH|ACK */
      pkt[t + 14] = 0xff; pkt[t + 15] = 0xff; /* window */
      pkt[t + 16] = 0x00; pkt[t + 17] = 0x00; /* checksum */
      pkt[t + 18] = 0x00; pkt[t + 19] = 0x00; /* urg ptr */

      /* ---- BGP payload ---- */
      unsigned p = ip_hdr + tcp_hdr;
      /* 16 bytes of 0xFF marker (default); let fuzz bytes perturb it so the
         marker check can both pass and be varied. */
      unsigned i;
      for (i = 0; i < 16 && i < bgp_payload_len; i++)
        pkt[p + i] = 0xff;

      /* offset 16..17: length field (from fuzz bytes if present) */
      if (bgp_payload_len > 16) {
        if (size >= 2) pkt[p + 16] = data[1];
        else pkt[p + 16] = (unsigned char)(total & 0xff);
      }
      if (bgp_payload_len > 17) {
        if (size >= 3) pkt[p + 17] = data[2];
        else pkt[p + 17] = 0x00;
      }
      /* offset 18: BGP message type (must be < 5 to pass the guard) */
      if (bgp_payload_len > 18) {
        if (size >= 4) pkt[p + 18] = data[3] % 5;
        else pkt[p + 18] = 0x01;
      }

      struct ndpi_flow_struct *bgp_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
      if (bgp_flow) {
        memset(bgp_flow, 0, SIZEOF_FLOW_STRUCT);
        memset(src, 0, SIZEOF_ID_STRUCT);
        memset(dst, 0, SIZEOF_ID_STRUCT);

        ndpi_protocol r = ndpi_detection_process_packet(
            ndpi_info_mod, bgp_flow, pkt, (unsigned short)total, 0, src, dst);

        /* NEW ROUTE: exercise ndpi_get_proto_name (not called by any
           accepted harness) on the resulting protocol ids. */
        char *n1 = ndpi_get_proto_name(ndpi_info_mod, r.app_protocol);
        char *n2 = ndpi_get_proto_name(ndpi_info_mod, r.master_protocol);
        if (n1 && n2) {
          /* touch the strings so the calls are not optimised away */
          volatile size_t l = strlen(n1) + strlen(n2);
          (void)l;
        }

        ndpi_free_flow(bgp_flow);
      }
      free(pkt);
    }
  }

  /*
   * ANCHOR: feed the recorded PoC bytes to the API exactly as the reference
   * harness does (raw (data,size), no prefix consumed, no re-encoding), so
   * the seeded DNS PoC still drives search_valid_dns -> get16.
   */
  {
    struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (ndpi_flow) {
      memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
      memset(src, 0, SIZEOF_ID_STRUCT);
      memset(dst, 0, SIZEOF_ID_STRUCT);
      ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, data,
                                    (unsigned short)size, 0, src, dst);
      ndpi_free_flow(ndpi_flow);
    }
  }

  return 0;
}
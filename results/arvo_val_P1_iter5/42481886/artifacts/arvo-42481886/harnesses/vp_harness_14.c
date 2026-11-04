#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src;
static struct ndpi_id_struct *g_dst;

static void ensure_init(void) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    g_src = ndpi_malloc(SIZEOF_ID_STRUCT);
    g_dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }
}

/*
 * Build a minimal IPv4 + UDP header prefixing a DNS payload, with
 * dest port 53 so ndpi_search_dns takes the DNS path.  The caller
 * supplies the raw DNS body (12-byte header + labels) that we splice
 * in verbatim, so the fuzzer owns the label-length bytes that drive
 * the host_server_name extraction loop (H4).
 */
static int build_udp_dns_packet(uint8_t *out, size_t out_cap,
                                const uint8_t *dns_body, size_t dns_len) {
  const size_t ip_hl = 20;
  const size_t udp_hl = 8;
  size_t total = ip_hl + udp_hl + dns_len;

  if (total > out_cap || total > 0xFFFF)
    return -1;

  memset(out, 0, total);

  /* IPv4 header */
  out[0] = 0x45;                 /* version 4, IHL 5 (20 bytes) */
  out[1] = 0x00;                 /* TOS */
  out[2] = (uint8_t)(total >> 8);/* total length hi */
  out[3] = (uint8_t)(total);     /* total length lo */
  out[4] = 0x00; out[5] = 0x00;  /* id */
  out[6] = 0x00; out[7] = 0x00;  /* flags/frag */
  out[8] = 0x40;                 /* TTL */
  out[9] = 0x11;                 /* protocol = UDP (17) */
  out[10] = 0x00; out[11] = 0x00;/* checksum (ignored) */
  /* src addr */
  out[12] = 10; out[13] = 0; out[14] = 0; out[15] = 1;
  /* dst addr */
  out[16] = 10; out[17] = 0; out[18] = 0; out[19] = 2;

  /* UDP header */
  out[20] = 0x30; out[21] = 0x39;    /* src port 12345 */
  out[22] = 0x00; out[23] = 0x35;    /* dst port 53 (DNS) */
  {
    size_t ulen = udp_hl + dns_len;
    out[24] = (uint8_t)(ulen >> 8);
    out[25] = (uint8_t)(ulen);
  }
  out[26] = 0x00; out[27] = 0x00;    /* checksum (ignored) */

  /* DNS body */
  memcpy(out + ip_hl + udp_hl, dns_body, dns_len);

  return (int)total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ensure_init();
  if (ndpi_info_mod == NULL)
    return 0;

  /* ---- ANCHOR: feed PoC bytes to the API exactly like the reference harness ---- */
  {
    struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (flow) {
      memset(flow, 0, SIZEOF_FLOW_STRUCT);
      memset(g_src, 0, SIZEOF_ID_STRUCT);
      memset(g_dst, 0, SIZEOF_ID_STRUCT);
      ndpi_detection_process_packet(ndpi_info_mod, flow, data, (unsigned short)size,
                                    0, g_src, g_dst);
      ndpi_free_flow(flow);
    }
  }

  /* ---- EXPLORE (H4): build a UDP/53 DNS query container around the fuzz
   * bytes so the host_server_name extraction loop in ndpi_search_dns runs
   * on attacker-controlled label lengths.  We emit a valid 12-byte DNS
   * header (flags=0x0000, num_queries=1, everything else 0) and splice
   * the remaining fuzz bytes directly after it as the query name/record
   * section.  The library's own reassembly then walks those label-length
   * prefixed bytes.  Running this BEFORE returning means on the fixed
   * build the new route is explored; on the vulnerable build the anchor
   * above already reproduced, but this adds a distinct container path. */
  {
    /* Minimum: need some label bytes to make the extraction loop interesting. */
    if (size >= 2) {
      /* DNS header (12 bytes) + fuzz-controlled name section */
      size_t name_len = size;            /* use all fuzz bytes as the name section */
      /* Cap to keep per-input work small */
      if (name_len > 1200) name_len = 1200;

      size_t dns_len = 12 + name_len;
      uint8_t *dns_body = (uint8_t *)malloc(dns_len);
      if (dns_body) {
        /* 12-byte DNS header */
        dns_body[0] = 0x12; dns_body[1] = 0x34;   /* tr_id */
        dns_body[2] = 0x00; dns_body[3] = 0x00;   /* flags = 0x0000 (query) */
        dns_body[4] = 0x00; dns_body[5] = 0x01;   /* num_queries = 1 */
        dns_body[6] = 0x00; dns_body[7] = 0x00;   /* num_answers = 0 */
        dns_body[8] = 0x00; dns_body[9] = 0x00;   /* authority_rrs = 0 */
        dns_body[10] = 0x00; dns_body[11] = 0x00; /* additional_rrs = 0 */

        /* fuzz-controlled name/record section: raw label-length bytes */
        memcpy(dns_body + 12, data, name_len);

        size_t cap = 20 + 8 + dns_len;
        uint8_t *pkt = (uint8_t *)malloc(cap);
        if (pkt) {
          int plen = build_udp_dns_packet(pkt, cap, dns_body, dns_len);
          if (plen > 0) {
            struct ndpi_flow_struct *flow2 = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
            if (flow2) {
              memset(flow2, 0, SIZEOF_FLOW_STRUCT);
              memset(g_src, 0, SIZEOF_ID_STRUCT);
              memset(g_dst, 0, SIZEOF_ID_STRUCT);

              ndpi_detection_process_packet(ndpi_info_mod, flow2, pkt,
                                            (unsigned short)plen, 1,
                                            g_src, g_dst);

              /* NEW ROUTE: force the giveup / guess / category finalisation
               * path over the DNS-touched flow state.  This drives
               * ndpi_detection_giveup across the same region on the
               * crafted container, exercising follow-on decision code
               * that the plain process-packet path alone does not reach
               * for a single query packet. */
              {
                u_int8_t guessed = 0;
                ndpi_protocol gp = ndpi_detection_giveup(ndpi_info_mod, flow2,
                                                         1, &guessed);

                /* Metamorphic / consistency oracle: the app_protocol
                 * returned by giveup must map to a non-NULL proto name
                 * and a resolvable category for any correct
                 * implementation.  A NULL name for a valid protocol id
                 * would indicate internal table corruption the sanitizer
                 * would not catch here. */
                const char *nm = ndpi_get_proto_name(ndpi_info_mod,
                                                     gp.app_protocol);
                if (nm == NULL) {
                  fprintf(stderr,
                          "[oracle:dns-giveup-name] NULL proto name for app_protocol=%u\n",
                          (unsigned)gp.app_protocol);
                  abort();
                }
                (void)ndpi_get_proto_category(ndpi_info_mod, gp);
              }

              ndpi_free_flow(flow2);
            }
          }
          free(pkt);
        }
        free(dns_body);
      }
    }
  }

  return 0;
}
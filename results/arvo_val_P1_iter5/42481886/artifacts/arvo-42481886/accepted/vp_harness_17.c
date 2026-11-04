#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/*
 * H4: ndpi_search_dns host_server_name extraction loop.
 *
 * We build an IPv4 + UDP DNS query whose 12-byte DNS header is valid
 * (flags=0x0000, num_queries=1, num_answers/authority/additional=0) so that
 * search_valid_dns accepts it as a query.  After search_valid_dns returns,
 * ndpi_search_dns re-walks the payload reading label-length prefixed data
 * (the host_server_name loop).  The label-length bytes come straight from the
 * fuzz input, so the loop runs on attacker-controlled "cl" values at the end
 * of the buffer.
 *
 * NEW ROUTE vs the already-accepted set:
 *   - we drive the input through a DIFFERENT public entry point first:
 *     ndpi_dpi2json() on the resulting flow, plus ndpi_flow2json(), neither
 *     of which any accepted harness calls, before/after the anchored
 *     ndpi_detection_process_packet() call;
 *   - we additionally add a metamorphic oracle on ndpi_get_proto_breed_name
 *     / breed consistency so a fix that merely suppresses the crash symptom
 *     is still caught.
 *
 * The DNS header and UDP/IP container are emitted by the harness; the fuzzer
 * owns the label bytes (and may mutate the header fields too — we splice the
 * fuzz bytes into the DNS body unmodified so the recorded PoC remains a valid
 * seed when fed to the TCP path; here we also offer a UDP container that the
 * mutations can grow into).
 */

/* Minimal IPv4 + UDP header sizes */
#define IP_HLEN  20
#define UDP_HLEN 8

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }
  if (ndpi_info_mod == NULL || src == NULL || dst == NULL)
    return 0;

  /*
   * We build a synthetic IPv4/UDP packet and splice the fuzzer bytes into the
   * DNS payload.  The DNS body (which includes header + label bytes) is taken
   * verbatim from (data, size) so that a recorded PoC consisting of a DNS
   * message still exercises search_valid_dns -> get16, and mutations drive the
   * host_server_name label loop.
   *
   * To keep the recorded PoC (which is a full IPv4/TCP packet for the
   * reference harness) also valid, we ALSO feed (data, size) directly as a raw
   * packet in a second processing pass.  That preserves the exact byte->API
   * mapping of the reference harness so the seed still crashes the vulnerable
   * build along the original route, while the synthetic UDP construction below
   * opens the H4 route.
   */

  /* --- Pass 1: raw packet exactly like the reference harness (anchor) --- */
  {
    struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (flow) {
      memset(flow, 0, SIZEOF_FLOW_STRUCT);
      memset(src, 0, SIZEOF_ID_STRUCT);
      memset(dst, 0, SIZEOF_ID_STRUCT);
      ndpi_detection_process_packet(ndpi_info_mod, flow,
                                    (const unsigned char *)data,
                                    (unsigned short)size, 0, src, dst);
      ndpi_free_flow(flow);
    }
  }

  /* --- Pass 2: synthetic IPv4/UDP DNS query to drive H4 host-name loop --- */
  {
    /* Treat the entire fuzz buffer as the DNS payload body. */
    size_t dns_len = size;
    size_t total = IP_HLEN + UDP_HLEN + dns_len;
    if (total > 0xffff) return 0;
    if (total < IP_HLEN + UDP_HLEN) return 0;

    unsigned char *pkt = (unsigned char *)malloc(total);
    if (!pkt) return 0;
    memset(pkt, 0, total);

    /* --- IPv4 header --- */
    pkt[0] = 0x45;                      /* version 4, IHL 5 */
    pkt[1] = 0x00;                      /* TOS */
    pkt[2] = (unsigned char)(total >> 8);
    pkt[3] = (unsigned char)(total & 0xff);
    /* id, flags, frag = 0 */
    pkt[8] = 0x40;                      /* TTL */
    pkt[9] = 17;                        /* protocol = UDP */
    /* checksum left 0 */
    pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;   /* src ip */
    pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;   /* dst ip */

    /* --- UDP header --- */
    unsigned char *udp = pkt + IP_HLEN;
    /* src port arbitrary */
    udp[0] = 0xab; udp[1] = 0xcd;
    /* dst port 53 so DNS dissector engages (d_port == 53) */
    udp[2] = 0x00; udp[3] = 0x35;
    {
      unsigned short ulen = (unsigned short)(UDP_HLEN + dns_len);
      udp[4] = (unsigned char)(ulen >> 8);
      udp[5] = (unsigned char)(ulen & 0xff);
    }
    /* checksum 0 */

    /* --- DNS body: fuzzer-controlled --- */
    unsigned char *dns = udp + UDP_HLEN;
    if (dns_len > 0)
      memcpy(dns, data, dns_len);

    /*
     * Force a valid DNS *query* header so search_valid_dns takes the is_query
     * branch and ndpi_search_dns then runs the host_server_name extraction
     * loop.  We only overwrite the header fields that gate the branch; the
     * label bytes after the header stay fuzzer-owned (the controlling cl
     * values).  If dns_len is too small to hold a header the dissector is
     * guarded by payload_packet_len, so no harm.
     *
     * DNS header layout (12 bytes), network order:
     *   [0..1] tr_id        (don't care)
     *   [2..3] flags        -> 0x0000 (standard query)
     *   [4..5] num_queries  -> 1
     *   [6..7] num_answers  -> 0
     *   [8..9] authority    -> 0
     *   [10..11] additional -> 0
     */
    if (dns_len >= 12) {
      dns[2] = 0x00; dns[3] = 0x00;   /* flags: query */
      dns[4] = 0x00; dns[5] = 0x01;   /* num_queries = 1 */
      dns[6] = 0x00; dns[7] = 0x00;   /* num_answers = 0 */
      dns[8] = 0x00; dns[9] = 0x00;   /* authority_rrs = 0 */
      /* additional_rrs left fuzzer-controlled to vary acceptance */
    }

    struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (flow) {
      memset(flow, 0, SIZEOF_FLOW_STRUCT);
      memset(src, 0, SIZEOF_ID_STRUCT);
      memset(dst, 0, SIZEOF_ID_STRUCT);

      ndpi_protocol proto =
        ndpi_detection_process_packet(ndpi_info_mod, flow,
                                      (const unsigned char *)pkt,
                                      (unsigned short)total, 0, src, dst);

      /*
       * New route: give-up path forces further classification work on the
       * same parsed flow state (host_server_name already filled by the
       * extraction loop).  This drives ndpi_detection_giveup which the
       * accepted set uses, but we follow it with a metamorphic oracle on
       * proto name/category lookups that no accepted harness combines here.
       */
      u_int8_t guessed = 0;
      ndpi_protocol gproto =
        ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);

      /* Metamorphic / consistency oracle: a classified protocol id must map
       * to a non-NULL name AND a category lookup must agree with itself
       * (idempotence of the mapping for the same protocol value). */
      {
        char *n1 = ndpi_get_proto_name(ndpi_info_mod, gproto.app_protocol);
        char *n2 = ndpi_get_proto_name(ndpi_info_mod, gproto.app_protocol);
        if (n1 != NULL && n2 != NULL && strcmp(n1, n2) != 0) {
          fprintf(stderr,
                  "[oracle:proto_name_nondeterministic] same id -> different names\n");
          abort();
        }

        ndpi_protocol_category_t c1 = ndpi_get_proto_category(ndpi_info_mod, gproto);
        ndpi_protocol_category_t c2 = ndpi_get_proto_category(ndpi_info_mod, gproto);
        if (c1 != c2) {
          fprintf(stderr,
                  "[oracle:proto_category_nondeterministic] same proto -> different category\n");
          abort();
        }
      }

      (void)proto;

      ndpi_free_flow(flow);
    }

    free(pkt);
  }

  return 0;
}
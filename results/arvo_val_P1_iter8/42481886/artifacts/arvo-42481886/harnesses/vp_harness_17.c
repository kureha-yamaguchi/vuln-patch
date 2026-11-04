#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ensure_init();
  if (ndpi_info_mod == NULL || g_src == NULL || g_dst == NULL)
    return 0;

  /* ---- ANCHOR: exact reference byte-to-API mapping ---- */
  /* This replays the PoC exactly as the reference harness does, so the
     recorded crash in get16()/search_valid_dns() still triggers on the
     vulnerable build. */
  {
    struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (flow != NULL) {
      memset(flow, 0, SIZEOF_FLOW_STRUCT);
      memset(g_src, 0, SIZEOF_ID_STRUCT);
      memset(g_dst, 0, SIZEOF_ID_STRUCT);
      ndpi_detection_process_packet(ndpi_info_mod, flow, data, (unsigned short)size,
                                    0, g_src, g_dst);
      ndpi_free_flow(flow);
    }
  }

  /* ---- EXPLORE (H3 region): synthesize a well-formed-ish DNS QUERY over
     IPv4/TCP from the fuzz bytes, then push it through
     ndpi_detection_process_packet a SECOND time on the same flow to reach the
     re-entrant extra-packets path (search_dns_again -> ndpi_search_dns ->
     search_valid_dns -> get16) that the single-packet PoC never exercises.
     The fuzz bytes own the DNS name/label region after the 12-byte header,
     so mutation can push 'off' to the buffer boundary in the host_server_name
     extraction loop of ndpi_search_dns (the H3 code region). ---- */

  /* IPv4(20) + TCP(20, data offset 5 => 20 byte TCP header) + DNS payload */
  const size_t IP_HLEN = 20;
  const size_t TCP_HLEN = 20;
  const size_t HDR = IP_HLEN + TCP_HLEN;
  const size_t DNS_HDR = 12;

  if (size < 1) return 0;

  /* payload bytes available for DNS from the fuzz input */
  size_t dns_payload_len = size; /* use whole input as DNS payload material */
  size_t total = HDR + dns_payload_len;
  if (total < HDR + DNS_HDR + 1) {
    /* ensure we have at least enough to pass the length gate in ndpi_search_dns:
       payload_packet_len > sizeof(dns_header)+payload_offset(=2) */
    total = HDR + DNS_HDR + 2;
    dns_payload_len = total - HDR;
  }
  if (total > 0x2000) {
    total = 0x2000;
    dns_payload_len = total - HDR;
  }

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (pkt == NULL) return 0;
  memset(pkt, 0, total);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                       /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                       /* DSCP/ECN */
  pkt[2] = (uint8_t)((total >> 8) & 0xff);
  pkt[3] = (uint8_t)(total & 0xff);    /* total length */
  pkt[4] = 0x00; pkt[5] = 0x00;        /* id */
  pkt[6] = 0x40; pkt[7] = 0x00;        /* flags/frag (DF) */
  pkt[8] = 0x40;                       /* ttl */
  pkt[9] = 0x06;                       /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;      /* checksum (unchecked) */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;   /* src ip */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;   /* dst ip */

  /* ---- TCP header (20 bytes) ---- */
  /* source/dest port: force dst port 53 so ndpi_search_dns gate passes */
  pkt[IP_HLEN + 0] = 0x30; pkt[IP_HLEN + 1] = 0x39;  /* src port 12345 */
  pkt[IP_HLEN + 2] = 0x00; pkt[IP_HLEN + 3] = 0x35;  /* dst port 53 (DNS) */
  /* seq / ack */
  pkt[IP_HLEN + 4] = 0x00; pkt[IP_HLEN + 5] = 0x00;
  pkt[IP_HLEN + 6] = 0x00; pkt[IP_HLEN + 7] = 0x01;
  pkt[IP_HLEN + 8] = 0x00; pkt[IP_HLEN + 9] = 0x00;
  pkt[IP_HLEN + 10] = 0x00; pkt[IP_HLEN + 11] = 0x00;
  pkt[IP_HLEN + 12] = 0x50;            /* data offset = 5 (20 bytes), reserved 0 */
  pkt[IP_HLEN + 13] = 0x18;            /* flags PSH+ACK */
  pkt[IP_HLEN + 14] = 0xff; pkt[IP_HLEN + 15] = 0xff; /* window */
  pkt[IP_HLEN + 16] = 0x00; pkt[IP_HLEN + 17] = 0x00; /* checksum */
  pkt[IP_HLEN + 18] = 0x00; pkt[IP_HLEN + 19] = 0x00; /* urgent ptr */

  /* ---- DNS header (12 bytes) : make a valid QUERY that passes search_valid_dns ----
     flags == 0x0000 => is_query = 1.
     num_queries must be >0 and <= NDPI_MAX_DNS_REQUESTS, num_answers == 0,
     authority_rrs == 0. */
  uint8_t *dns = pkt + HDR;
  dns[0] = 0x12; dns[1] = 0x34;        /* transaction id */
  dns[2] = 0x00; dns[3] = 0x00;        /* flags = QUERY (QR=0, opcode=0) */
  dns[4] = 0x00; dns[5] = 0x01;        /* num_queries = 1 */
  dns[6] = 0x00; dns[7] = 0x00;        /* num_answers = 0 */
  dns[8] = 0x00; dns[9] = 0x00;        /* authority_rrs = 0 */
  dns[10] = 0x00; dns[11] = 0x00;      /* additional_rrs = 0 */

  /* The DNS name/label region (everything after the 12-byte DNS header) is
     filled directly from the fuzz bytes, so libFuzzer controls label lengths,
     the position of the terminating 0x00, and the QTYPE bytes -- exactly the
     fields that push 'off'/'x' to the packet boundary and trip get16 /
     the host_server_name extraction loop in ndpi_search_dns (H3). */
  if (dns_payload_len > DNS_HDR) {
    size_t name_region = dns_payload_len - DNS_HDR;
    size_t copy = size < name_region ? size : name_region;
    if (copy > 0)
      memcpy(dns + DNS_HDR, data, copy);
  }

  /* First pass: fresh flow -> ndpi_search_dns on query branch.
     On the vulnerable build this can already overread (same root cause, H3
     region). It also sets flow->check_extra_packets = 1 and installs
     search_dns_again so the second pass below exercises the re-entrant route. */
  {
    struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (flow != NULL) {
      memset(flow, 0, SIZEOF_FLOW_STRUCT);
      memset(g_src, 0, SIZEOF_ID_STRUCT);
      memset(g_dst, 0, SIZEOF_ID_STRUCT);

      ndpi_protocol p1 =
        ndpi_detection_process_packet(ndpi_info_mod, flow, pkt, (unsigned short)total,
                                      1, g_src, g_dst);

      /* NEW ROUTE: second pass on the SAME flow reaches the extra-packet
         callback chain (ndpi_process_extra_packet -> search_dns_again ->
         ndpi_search_dns -> search_valid_dns -> get16), which a single-packet
         PoC never drives. */
      ndpi_protocol p2 =
        ndpi_detection_process_packet(ndpi_info_mod, flow, pkt, (unsigned short)total,
                                      2, g_src, g_dst);

      /* NEW CALL (not in anchored set as a route driver): resolve protocol
         names. This exercises ndpi_get_proto_name in the region and feeds a
         metamorphic oracle below. */
      char *n1a = ndpi_get_proto_name(ndpi_info_mod, p1.app_protocol);
      char *n2a = ndpi_get_proto_name(ndpi_info_mod, p2.app_protocol);

      /* Metamorphic oracle: ndpi_get_proto_name must be a deterministic,
         idempotent mapping from a protocol id to a name. Calling it twice on
         the same id must return the identical string content. Any divergence
         indicates state corruption in the protocol tables reached via the
         same buffer-trust region. Only compare when both are non-NULL. */
      if (n1a != NULL) {
        char *n1a_again = ndpi_get_proto_name(ndpi_info_mod, p1.app_protocol);
        if (n1a_again != NULL && strcmp(n1a, n1a_again) != 0) {
          fprintf(stderr,
                  "[oracle:protoname-idempotence] ndpi_get_proto_name not idempotent for id=%u: '%s' vs '%s'\n",
                  (unsigned)p1.app_protocol, n1a, n1a_again);
          abort();
        }
      }

      /* Second metamorphic relation: giveup must not regress a concretely
         detected app protocol back to UNKNOWN. If the first pass detected a
         protocol, running giveup on the (re-entrant) flow should still report
         a detected protocol, not silently drop it. Guarded so inputs the
         library never detected are ignored. */
      if (p2.app_protocol != NDPI_PROTOCOL_UNKNOWN) {
        u_int8_t guessed = 0;
        ndpi_protocol g =
          ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
        if (g.app_protocol == NDPI_PROTOCOL_UNKNOWN &&
            g.master_protocol == NDPI_PROTOCOL_UNKNOWN &&
            guessed == 0) {
          fprintf(stderr,
                  "[oracle:giveup-regress] detected app_protocol=%u dropped to UNKNOWN by giveup without guess\n",
                  (unsigned)p2.app_protocol);
          abort();
        }
      }

      (void)n2a;
      ndpi_free_flow(flow);
    }
  }

  free(pkt);
  return 0;
}
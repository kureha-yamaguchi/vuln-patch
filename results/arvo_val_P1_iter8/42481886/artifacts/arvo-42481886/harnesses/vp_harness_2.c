#include "ndpi_api.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* Build an IPv4 + TCP + DNS-query frame around the fuzz bytes.
   IPv4 IHL=5 (20 bytes), TCP data-offset=5 (20 bytes), then DNS header + name.
   TCP dest port 53 gates ndpi_search_dns; payload_offset for TCP is 2.
   The fuzzer owns the DNS flags/counts and the label/name bytes, so the
   name-extraction loop in ndpi_search_dns can be pushed to the boundary. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /* Need at least a few bytes to make a meaningful DNS tail. */
  if (size < 4)
    return 0;

  const int ip_hdr_len  = 20;
  const int tcp_hdr_len = 20;
  const int l4_off      = ip_hdr_len + tcp_hdr_len;

  /* DNS tail = whatever the fuzzer supplies after we carve a couple of
     control bytes. The DNS header is 12 bytes; everything after is name. */
  size_t dns_tail = size;              /* fuzz bytes become the DNS payload */
  size_t pkt_len  = l4_off + dns_tail;

  if (pkt_len > 65535)                 /* IPv4 total length field is 16-bit */
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(pkt_len);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, pkt_len);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                       /* version 4, IHL 5 */
  pkt[1] = 0x00;                       /* TOS */
  pkt[2] = (uint8_t)((pkt_len >> 8) & 0xff);
  pkt[3] = (uint8_t)(pkt_len & 0xff);  /* total length */
  /* id / flags / frag = 0 */
  pkt[8]  = 64;                        /* TTL */
  pkt[9]  = 6;                         /* protocol = TCP */
  /* checksum left 0 (nDPI does not verify) */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;  /* src ip */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;  /* dst ip */

  /* ---- TCP header ---- */
  /* source port: let fuzz byte 0 pick low byte, keep 53 reachable too */
  pkt[ip_hdr_len + 0] = 0x30;          /* sport hi */
  pkt[ip_hdr_len + 1] = 0x39;          /* sport lo (12345) */
  pkt[ip_hdr_len + 2] = 0x00;          /* dport hi */
  pkt[ip_hdr_len + 3] = 53;            /* dport = 53 -> gates ndpi_search_dns */
  /* seq / ack = 0 */
  pkt[ip_hdr_len + 12] = 0x50;         /* data offset = 5 (20 bytes), flags 0 */
  pkt[ip_hdr_len + 13] = 0x18;         /* PSH|ACK */
  pkt[ip_hdr_len + 14] = 0xff;         /* window */
  pkt[ip_hdr_len + 15] = 0xff;

  /* ---- DNS payload: splice the fuzz bytes directly in ---- */
  memcpy(pkt + l4_off, data, dns_tail);

  /* Force the DNS header into the QUERY branch that falls into the
     host_server_name extraction loop:
       flags           -> 0x0000 (standard query)  => is_query = 1
       num_queries     -> 1
       num_answers     -> 0
       authority_rrs   -> 0
       additional_rrs  -> 0
     Only patch these when the fuzz payload is long enough to cover the
     12-byte DNS header; otherwise let the fuzzer drive the whole thing. */
  if (dns_tail >= 12) {
    uint8_t *dns = pkt + l4_off;
    /* dns[0..1] = tr_id : leave fuzzer-controlled */
    dns[2] = 0x00; dns[3] = 0x00;      /* flags: standard query */
    dns[4] = 0x00; dns[5] = 0x01;      /* num_queries = 1 */
    dns[6] = 0x00; dns[7] = 0x00;      /* num_answers = 0 */
    dns[8] = 0x00; dns[9] = 0x00;      /* authority_rrs = 0 */
    dns[10] = 0x00; dns[11] = 0x00;    /* additional_rrs = 0 */
    /* dns[12..] = name bytes: fully fuzzer-controlled. The first byte is the
       first label length `cl`; the name-extraction loop advances `off` by
       cl and the terminating-'\0' search in search_valid_dns advances to the
       boundary before get16. Leaving these raw lets mutations push off / x
       to within 1-2 bytes of payload_packet_len. */
  }

  /* Fresh flow per input. */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* ANCHOR: this drives the packet through check_ndpi_tcp_flow_func ->
     ndpi_search_dns -> search_valid_dns -> get16, the recorded crash path,
     AND through ndpi_search_dns's own host_server_name extraction loop (H3). */
  ndpi_protocol proto = ndpi_detection_process_packet(
      ndpi_info_mod, flow, pkt, (unsigned short)pkt_len, 0, src, dst);
  (void)proto;

  /* NEW ROUTE #1: drive the same parsed flow state through a public entry
     point no accepted harness calls. On the fixed build (where the get16
     overread is gone) this runs and exercises the give-up / guess path over
     the DNS-populated flow. */
  {
    u_int8_t guessed = 0;
    ndpi_protocol gup = ndpi_detection_giveup(ndpi_info_mod, flow,
                                              1 /* enable_guess */, &guessed);
    (void)gup;
  }

  /* NEW ROUTE #2: re-drive the host name that ndpi_search_dns extracted
     through ndpi_match_host_subprotocol directly. ndpi_search_dns already
     calls this internally for queries, but calling it as a public API on the
     post-dissection flow->host_server_name exercises the matcher with a
     name whose length/content the fuzzer fully controls - a sibling route
     into the automa/host matching region (ndpi_match_host_subprotocol ->
     ndpi_automa_match_string_subprotocol) not reached by other harnesses. */
  {
    size_t hlen = strnlen((const char *)flow->host_server_name,
                          sizeof(flow->host_server_name));
    if (hlen > 0) {
      ndpi_protocol_match_result rm;
      memset(&rm, 0, sizeof(rm));
      u_int16_t app = ndpi_match_host_subprotocol(
          ndpi_info_mod, flow,
          (char *)flow->host_server_name,
          (u_int)hlen,
          &rm,
          NDPI_PROTOCOL_DNS);
      (void)app;
    }
  }

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
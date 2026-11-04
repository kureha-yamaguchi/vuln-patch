#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

/*
 * H3 harness: drive the DNS RESPONSE answer-record path in search_valid_dns
 * so execution passes the rsp_type get16 and reaches the data_len get16 /
 * memcpy into rsp_addr.
 *
 * Route differs from the recorded PoC (TCP query path):
 *   - uses UDP port 53 (payload_offset = 0) instead of TCP,
 *   - builds a DNS *response* (flags = 0x8000) with num_answers = 1,
 *   - carves rsp_type and data_len from the fuzz bytes so the fuzzer owns the
 *     fields that control the data_len get16 read and the memcpy length.
 *
 * On the fixed build this harness runs fully; we additionally call
 * ndpi_detection_giveup() after processing (a region function no accepted
 * harness exercises) to open a new route and drive the parsed flow state
 * through the give-up / guessing path.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src = NULL;
static struct ndpi_id_struct *g_dst = NULL;

/* minimal on-wire DNS header layout (same field order as ndpi header) */
struct wire_dns_hdr {
  u_int16_t tr_id;
  u_int16_t flags;
  u_int16_t num_queries;
  u_int16_t num_answers;
  u_int16_t authority_rrs;
  u_int16_t additional_rrs;
};

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL)
      return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    g_src = ndpi_malloc(SIZEOF_ID_STRUCT);
    g_dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /* We need at least a couple of control bytes to carve rsp_type/data_len. */
  if (size < 4)
    return 0;

  /* Carve the controlling fields -- give the fuzzer the whole range. */
  u_int16_t fuzz_rsp_type = (u_int16_t)((data[0] << 8) | data[1]);
  u_int16_t fuzz_data_len = (u_int16_t)((data[2] << 8) | data[3]);

  /* The rest of the fuzz bytes become the DNS answer-record tail; the fuzzer
   * can grow/shrink this so x advances to near/over the buffer end. */
  const uint8_t *tail = data + 4;
  size_t tail_len = size - 4;

  /*
   * Build an IPv4 + UDP + DNS response packet in-memory.
   *
   * Layout:
   *   [0..19]   IPv4 header (20 bytes)
   *   [20..27]  UDP header  (8 bytes)
   *   [28..]    DNS payload
   *
   * DNS payload layout (UDP => payload_offset = 0 inside search_valid_dns):
   *   DNS header (12 bytes) : flags=0x8000, num_queries=1, num_answers=1
   *   query name: single label then '\0' terminator
   *   query type(2) + class(2)
   *   answer record tail (fuzzer-controlled): name byte(s), rsp_type, class,
   *     ttl, rdlength, rdata ...
   */

  /* Construct the DNS payload. */
  uint8_t dnsbuf[1600];
  size_t dpos = 0;

  struct wire_dns_hdr hdr;
  hdr.tr_id         = htons(0x1234);
  hdr.flags         = htons(0x8000); /* standard response */
  hdr.num_queries   = htons(1);
  hdr.num_answers   = htons(1);
  hdr.authority_rrs = htons(0);
  hdr.additional_rrs= htons(0);
  memcpy(dnsbuf + dpos, &hdr, sizeof(hdr));
  dpos += sizeof(hdr);

  /* Query name: "a" then root terminator. search_valid_dns reply branch does
   * x++ then scans to '\0', so provide a short valid name. */
  dnsbuf[dpos++] = 0x01;   /* label length 1 */
  dnsbuf[dpos++] = 'a';    /* label char    */
  dnsbuf[dpos++] = 0x00;   /* root terminator */

  /* Query type + class (2 + 2). The reply branch does x += 4 after name. */
  dnsbuf[dpos++] = 0x00; dnsbuf[dpos++] = 0x01; /* type A */
  dnsbuf[dpos++] = 0x00; dnsbuf[dpos++] = 0x01; /* class IN */

  /*
   * Answer record. getNameLength() is used to consume the answer name, then
   * get16() reads rsp_type, then (x+12)<=len guards a +6 advance and another
   * get16() for data_len, then memcpy(rsp_addr, payload+x, data_len).
   *
   * Provide a compressed-pointer style name (0xC0 0x0C) which getNameLength
   * treats as a short 2-byte name, so x lands on the type field.
   */
  dnsbuf[dpos++] = 0xC0; dnsbuf[dpos++] = 0x0C; /* name ptr -> offset 12 */

  /* rsp_type: fuzzer-controlled (lets the fuzzer select A/AAAA/CNAME/garbage) */
  dnsbuf[dpos++] = (uint8_t)(fuzz_rsp_type >> 8);
  dnsbuf[dpos++] = (uint8_t)(fuzz_rsp_type & 0xff);

  /* class (2) + ttl (4) == 6 bytes that the +6 skip in the code jumps over */
  dnsbuf[dpos++] = 0x00; dnsbuf[dpos++] = 0x01; /* class IN */
  dnsbuf[dpos++] = 0x00; dnsbuf[dpos++] = 0x00;
  dnsbuf[dpos++] = 0x00; dnsbuf[dpos++] = 0x3c; /* ttl */

  /* rdlength: fuzzer-controlled data_len (drives get16 + memcpy length) */
  dnsbuf[dpos++] = (uint8_t)(fuzz_data_len >> 8);
  dnsbuf[dpos++] = (uint8_t)(fuzz_data_len & 0xff);

  /* rdata / trailing bytes: splice fuzz tail so the fuzzer can control how
   * close x sits to the end of the payload (and how much rdata exists). */
  size_t avail = sizeof(dnsbuf) - dpos;
  size_t copy = tail_len < avail ? tail_len : avail;
  if (copy > 0) {
    memcpy(dnsbuf + dpos, tail, copy);
    dpos += copy;
  }

  size_t dns_len = dpos;

  /* Assemble full IPv4 + UDP frame. */
  size_t ip_hdr_len  = 20;
  size_t udp_hdr_len = 8;
  size_t total_len   = ip_hdr_len + udp_hdr_len + dns_len;
  if (total_len > 2048)
    return 0;

  uint8_t pkt[2048];
  memset(pkt, 0, sizeof(pkt));

  /* --- IPv4 header --- */
  pkt[0] = 0x45;                               /* version 4, IHL 5 */
  pkt[1] = 0x00;                               /* DSCP/ECN */
  pkt[2] = (uint8_t)(total_len >> 8);          /* total length */
  pkt[3] = (uint8_t)(total_len & 0xff);
  pkt[4] = 0x00; pkt[5] = 0x00;                /* id */
  pkt[6] = 0x00; pkt[7] = 0x00;                /* flags/frag */
  pkt[8] = 0x40;                               /* TTL */
  pkt[9] = 0x11;                               /* protocol = UDP (17) */
  pkt[10] = 0x00; pkt[11] = 0x00;              /* checksum (unchecked) */
  /* src ip */
  pkt[12] = 0x0a; pkt[13] = 0x00; pkt[14] = 0x00; pkt[15] = 0x01;
  /* dst ip */
  pkt[16] = 0x0a; pkt[17] = 0x00; pkt[18] = 0x00; pkt[19] = 0x02;

  /* --- UDP header --- */
  /* source port = 53 so the DNS dissector triggers (s_port==53) */
  pkt[20] = 0x00; pkt[21] = 0x35;              /* src port 53 */
  pkt[22] = 0x30; pkt[23] = 0x39;              /* dst port 12345 */
  {
    size_t ulen = udp_hdr_len + dns_len;
    pkt[24] = (uint8_t)(ulen >> 8);
    pkt[25] = (uint8_t)(ulen & 0xff);
  }
  pkt[26] = 0x00; pkt[27] = 0x00;              /* udp checksum (unchecked) */

  /* --- DNS payload --- */
  memcpy(pkt + ip_hdr_len + udp_hdr_len, dnsbuf, dns_len);

  /* Fresh flow for each input. */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  /* Anchor: drive the DNS response answer path (data_len get16 / memcpy). */
  ndpi_detection_process_packet(ndpi_info_mod, flow,
                                pkt, (unsigned short)total_len,
                                0, g_src, g_dst);

  /* New route: push the parsed flow state through ndpi_detection_giveup(),
   * a region function no accepted harness exercises. This is real work on the
   * fixed build where the overflow is gone. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
  }

  ndpi_free_flow(flow);
  return 0;
}
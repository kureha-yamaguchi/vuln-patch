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

/* Run one packet through the full detection path, then give up (explores a
   not-yet-exercised public entry point: ndpi_detection_giveup). */
static void run_packet(const uint8_t *pkt, size_t len) {
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) return;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt, (unsigned short)len,
                                0, g_src, g_dst);

  /* Drive a second route into the region: giveup forces guess/category paths
     over the same parsed flow state. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);
  }

  ndpi_free_flow(flow);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ensure_init();

  /* ANCHOR: feed the raw PoC bytes to the API exactly as the reference harness
     does, so the seeded PoC still reaches the known get16 site. We use the
     first byte only to choose whether to ALSO run the crafted H3 variant, but
     the raw packet is always passed through unchanged (identical mapping). */
  run_packet(data, size);

  /*
   * EXPLORE (H3): construct a DNS *response* over IPv4+UDP port 53 so execution
   * enters search_valid_dns's reply branch and the num_answers answer loop,
   * where get16 reads rsp_type then data_len and memcpy's data_len bytes into
   * rsp_addr.  The fuzzer owns rsp_type and data_len (carved from the tail of
   * the input, UNCLAMPED) so it can overflow the data_len get16 read or the
   * memcpy past payload_packet_len.
   *
   * We build the container ourselves so the fuzzer starts inside the right
   * dialect; the fuzz bytes are spliced into the fields that matter.
   */
  if (size >= 8) {
    /* Carve the fields that control the vulnerable site. */
    u_int16_t num_answers = 1;                  /* fixed: take the answer loop */
    u_int16_t rsp_type   = (u_int16_t)((data[0] << 8) | data[1]); /* fuzzer owned */
    u_int16_t data_len   = (u_int16_t)((data[2] << 8) | data[3]); /* fuzzer owned */
    u_int8_t  namelen    = data[4];             /* query-name length, fuzzer owned */
    u_int8_t  rdata_src  = data[5];             /* rdata fill byte */

    /* How many answer rdata bytes we actually place in the buffer: taken from
       the input but allowed to be short vs. data_len so the +data_len read /
       memcpy walks off the end. */
    size_t rdata_present = (size >= 7) ? (size - 7) : 0;
    const uint8_t *rdata_tail = (size >= 7) ? (data + 7) : data;

    /* Build Ethernet-less IPv4 + UDP + DNS. */
    uint8_t ip_proto = 17; /* UDP */

    /* DNS message body:
         header (12 bytes)
         query: [namelen][namelen label bytes][0x00][qtype:2][qclass:2]
         answer: name(1 byte: 0xc0? no -> simple label or pointer), then
                 type:2 class:2 ttl:4 rdlength:2 rdata...
       We keep the query name simple (a single label) then a NUL, then the
       answer.  search_valid_dns scans past the first NUL label of the first
       name, then x+=4, then for each answer: getNameLength, get16(rsp_type),
       (x+12<=len) x+=6, get16(data_len), memcpy. */

    uint8_t dns[300];
    size_t p = 0;

    /* --- DNS header (12 bytes) --- */
    dns[p++] = 0x12; dns[p++] = 0x34;          /* tr_id */
    dns[p++] = 0x80; dns[p++] = 0x00;          /* flags = 0x8000 response */
    dns[p++] = 0x00; dns[p++] = 0x01;          /* num_queries = 1 */
    dns[p++] = (uint8_t)(num_answers >> 8);
    dns[p++] = (uint8_t)(num_answers & 0xff);  /* num_answers = 1 */
    dns[p++] = 0x00; dns[p++] = 0x00;          /* authority_rrs = 0 */
    dns[p++] = 0x00; dns[p++] = 0x00;          /* additional_rrs = 0 */

    /* --- Query name: one label then NUL --- */
    {
      uint8_t nl = namelen;
      if (nl > 8) nl = 8;                       /* keep it compact */
      dns[p++] = nl;
      for (uint8_t i = 0; i < nl && p < sizeof(dns); i++)
        dns[p++] = (uint8_t)('a' + (i & 7));
      if (p < sizeof(dns)) dns[p++] = 0x00;     /* name terminator */
    }

    /* Note: search_valid_dns reply path skips the FIRST name differently
       (scans to NUL from x+1, then x+=4). The answer's own name is consumed
       by getNameLength. We provide a short answer name (pointer form 0xc0 0x0c
       -> getNameLength returns 2) so rsp_type/data_len line up at the end. */

    /* --- Answer record --- */
    if (p + 2 <= sizeof(dns)) {
      dns[p++] = 0xc0; dns[p++] = 0x0c;         /* compressed name pointer */
    }
    /* type (rsp_type, fuzzer owned) */
    if (p + 2 <= sizeof(dns)) {
      dns[p++] = (uint8_t)(rsp_type >> 8);
      dns[p++] = (uint8_t)(rsp_type & 0xff);
    }
    /* class */
    if (p + 2 <= sizeof(dns)) { dns[p++] = 0x00; dns[p++] = 0x01; }
    /* ttl */
    if (p + 4 <= sizeof(dns)) { dns[p++] = 0x00; dns[p++] = 0x00; dns[p++] = 0x00; dns[p++] = 0x00; }
    /* rdlength (data_len, fuzzer owned, UNCLAMPED) */
    if (p + 2 <= sizeof(dns)) {
      dns[p++] = (uint8_t)(data_len >> 8);
      dns[p++] = (uint8_t)(data_len & 0xff);
    }
    /* rdata: only as many bytes as the input provides (may be fewer than
       data_len claims -> overflow of memcpy / x+data_len read) */
    {
      size_t avail = sizeof(dns) - p;
      size_t ncopy = rdata_present;
      if (ncopy > avail) ncopy = avail;
      for (size_t i = 0; i < ncopy; i++)
        dns[p++] = rdata_tail ? rdata_tail[i] : rdata_src;
    }

    size_t dns_len = p;

    /* --- Assemble IPv4 + UDP around the DNS payload --- */
    size_t udp_len = 8 + dns_len;
    size_t ip_total = 20 + udp_len;

    if (ip_total <= 0xffff) {
      uint8_t pkt[400];
      if (ip_total <= sizeof(pkt)) {
        size_t q = 0;
        memset(pkt, 0, sizeof(pkt));

        /* IPv4 header (20 bytes) */
        pkt[q++] = 0x45;                         /* version=4, ihl=5 */
        pkt[q++] = 0x00;                         /* tos */
        pkt[q++] = (uint8_t)(ip_total >> 8);     /* total length */
        pkt[q++] = (uint8_t)(ip_total & 0xff);
        pkt[q++] = 0x00; pkt[q++] = 0x00;        /* id */
        pkt[q++] = 0x00; pkt[q++] = 0x00;        /* flags/frag */
        pkt[q++] = 0x40;                         /* ttl */
        pkt[q++] = ip_proto;                     /* protocol = UDP */
        pkt[q++] = 0x00; pkt[q++] = 0x00;        /* checksum (ignored) */
        pkt[q++] = 10; pkt[q++] = 0; pkt[q++] = 0; pkt[q++] = 1; /* src ip */
        pkt[q++] = 10; pkt[q++] = 0; pkt[q++] = 0; pkt[q++] = 2; /* dst ip */

        /* UDP header (8 bytes) : src=53 to hit the DNS dissector */
        pkt[q++] = 0x00; pkt[q++] = 0x35;        /* src port 53 */
        pkt[q++] = 0x30; pkt[q++] = 0x39;        /* dst port 12345 */
        pkt[q++] = (uint8_t)(udp_len >> 8);
        pkt[q++] = (uint8_t)(udp_len & 0xff);
        pkt[q++] = 0x00; pkt[q++] = 0x00;        /* checksum */

        /* DNS payload */
        memcpy(pkt + q, dns, dns_len);
        q += dns_len;

        run_packet(pkt, q);
      }
    }
  }

  return 0;
}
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

/*
 * EXPLORATION (H5): build a synthetic IPv4 + TCP DNS *response* packet whose
 * answer-section name is sized so getNameLength() walks labels right up to the
 * packet tail, after which search_valid_dns() calls get16() for rsp_type with
 * no re-check. The fuzzer owns the label-length bytes and the total length, so
 * it can slide the name boundary across the end of the buffer. This drives the
 * getNameLength callee path -- distinct from the PoC's query-branch get16.
 */
static void explore_dns_response(const uint8_t *data, size_t size) {
  /* IPv4(20) + TCP(20) + at least a DNS header(12) + a few answer bytes */
  const int ip_len = 20, tcp_len = 20, dns_hdr = 12;
  const int base = ip_len + tcp_len;

  /* pick a tail length for the DNS payload driven by the fuzzer */
  size_t avail = size;
  uint8_t tail_sel = avail > 0 ? data[0] : 0;
  /* DNS payload: header(12) + name/answer region controlled by fuzz bytes */
  int ans_region = 2 + (tail_sel % 40);          /* 2..41 bytes after header */
  int dns_total = dns_hdr + ans_region;
  int pkt_len = base + dns_total;

  if (pkt_len < 40 || pkt_len > 1500) return;

  uint8_t *pkt = (uint8_t *)malloc(pkt_len);
  if (!pkt) return;
  memset(pkt, 0, pkt_len);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                  /* ver 4, IHL 5 */
  pkt[1] = 0x00;
  pkt[2] = (pkt_len >> 8) & 0xff; /* total length */
  pkt[3] = pkt_len & 0xff;
  pkt[4] = 0; pkt[5] = 0;         /* id */
  pkt[6] = 0; pkt[7] = 0;         /* flags/frag */
  pkt[8] = 64;                    /* ttl */
  pkt[9] = 6;                     /* protocol = TCP */
  pkt[10] = 0; pkt[11] = 0;       /* checksum (unchecked) */
  /* src/dst addr */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header ---- */
  /* source port 53 so DNS dissector is gated in */
  pkt[20] = 0x00; pkt[21] = 0x35; /* src port 53 */
  pkt[22] = 0x30; pkt[23] = 0x39; /* dst port */
  pkt[24] = 0; pkt[25] = 0; pkt[26] = 0; pkt[27] = 1; /* seq */
  pkt[28] = 0; pkt[29] = 0; pkt[30] = 0; pkt[31] = 0; /* ack */
  pkt[32] = (5 << 4);             /* data offset 5 (20 bytes), no options */
  pkt[33] = 0x18;                 /* flags PSH|ACK */
  pkt[34] = 0xff; pkt[35] = 0xff; /* window */
  pkt[36] = 0; pkt[37] = 0;       /* checksum */
  pkt[38] = 0; pkt[39] = 0;       /* urgent */

  /* ---- DNS payload starts at base ---- */
  uint8_t *dns = pkt + base;
  /* transaction id */
  dns[0] = 0x12; dns[1] = 0x34;
  /* flags 0x8000 => RESPONSE branch */
  dns[2] = 0x80; dns[3] = 0x00;
  /* num_queries = 1 */
  dns[4] = 0x00; dns[5] = 0x01;
  /* num_answers = 1 (drives getNameLength answer loop) */
  dns[6] = 0x00; dns[7] = 0x01;
  /* authority_rrs = 0 */
  dns[8] = 0x00; dns[9] = 0x00;
  /* additional_rrs = 0 */
  dns[10] = 0x00; dns[11] = 0x00;

  /*
   * Fill the answer region after the header entirely from the fuzz bytes so
   * libFuzzer owns the label-length bytes and compression pointers that
   * getNameLength walks. This lets it place the name boundary at len-1.
   */
  uint8_t *ans = dns + dns_hdr;
  for (int i = 0; i < ans_region; i++) {
    ans[i] = (i + 1 < (int)avail) ? data[i + 1] : 0x03;
  }

  ensure_init();

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!flow) { free(pkt); return; }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, flow,
                                pkt, (unsigned short)pkt_len,
                                0, g_src, g_dst);

  ndpi_free_flow(flow);
  free(pkt);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ensure_init();

  /* ---- ANCHOR: exact reference byte-to-API mapping for the PoC ---- */
  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow == NULL) return 0;
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  /* Drive the exploration (H5 getNameLength response path) FIRST so that on
   * the fixed build, where the anchor no longer crashes, the fuzzer still
   * discovers the answer-section route. On the vulnerable build the anchor
   * below re-triggers the recorded crash as ground truth. */
  explore_dns_response(data, size);

  /* The recorded PoC crashes here, same construction as the reference. */
  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow,
                                data, (unsigned short)size,
                                0, g_src, g_dst);

  ndpi_free_flow(ndpi_flow);
  return 0;
}
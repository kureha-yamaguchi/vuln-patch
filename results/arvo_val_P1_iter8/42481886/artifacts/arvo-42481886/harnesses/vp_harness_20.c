#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/* Build an IPv4 + TCP (or UDP) packet carrying a DNS response payload.
   Fixed header magic takes the library straight into the DNS dissector;
   the fuzzer owns the DNS payload bytes (label lengths, counts, total len). */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /* Need at least: 1 control byte + some DNS payload */
  if (size < 16)
    return 0;

  /* Control byte selects L4 (TCP vs UDP) -> payload_offset 2 vs 0 */
  uint8_t ctrl = data[0];
  int use_tcp = (ctrl & 1);
  const uint8_t *dns = data + 1;
  size_t dns_len = size - 1;

  /* Cap DNS payload so the whole frame stays reasonable */
  if (dns_len > 1400)
    dns_len = 1400;

  /* L3/L4 header sizes */
  const size_t ip_hl = 20;
  const size_t l4_hl = use_tcp ? 20 : 8;

  size_t pkt_len = ip_hl + l4_hl + dns_len;
  if (pkt_len > 1500)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(pkt_len);
  if (!pkt)
    return 0;
  memset(pkt, 0, pkt_len);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                 /* DSCP/ECN */
  pkt[2] = (uint8_t)((pkt_len >> 8) & 0xff);  /* total length */
  pkt[3] = (uint8_t)(pkt_len & 0xff);
  pkt[4] = 0x00; pkt[5] = 0x01;  /* id */
  pkt[6] = 0x40; pkt[7] = 0x00;  /* flags/frag (DF) */
  pkt[8] = 0x40;                 /* TTL */
  pkt[9] = use_tcp ? 0x06 : 0x11;/* protocol TCP=6 / UDP=17 */
  pkt[10] = 0x00; pkt[11] = 0x00;/* checksum (ignored) */
  /* src ip */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst ip */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- L4 header ---- */
  uint8_t *l4 = pkt + ip_hl;
  if (use_tcp) {
    /* TCP: src port 53 (response), dst port arbitrary */
    l4[0] = 0x00; l4[1] = 53;     /* source port 53 */
    l4[2] = 0x30; l4[3] = 0x39;   /* dest port 12345 */
    /* seq */
    l4[4] = 0; l4[5] = 0; l4[6] = 0; l4[7] = 1;
    /* ack */
    l4[8] = 0; l4[9] = 0; l4[10] = 0; l4[11] = 0;
    l4[12] = 0x50;                /* data offset = 5 (20 bytes), reserved 0 */
    l4[13] = 0x18;               /* flags PSH|ACK */
    l4[14] = 0xff; l4[15] = 0xff;/* window */
    l4[16] = 0; l4[17] = 0;      /* checksum */
    l4[18] = 0; l4[19] = 0;      /* urgent */
  } else {
    /* UDP: src port 53 */
    l4[0] = 0x00; l4[1] = 53;     /* source port 53 */
    l4[2] = 0x30; l4[3] = 0x39;   /* dest port 12345 */
    size_t ulen = l4_hl + dns_len;
    l4[4] = (uint8_t)((ulen >> 8) & 0xff);
    l4[5] = (uint8_t)(ulen & 0xff);
    l4[6] = 0; l4[7] = 0;        /* checksum */
  }

  /* ---- DNS payload ---- */
  uint8_t *dp = pkt + ip_hl + l4_hl;
  memcpy(dp, dns, dns_len);

  /* Force the response branch + answer-record validity gate so
     search_valid_dns dives into the getNameLength/get16 answer loop.
     DNS header is 12 bytes; we need at least that much payload. */
  if (dns_len >= 12) {
    /* transaction id: leave fuzzer-controlled (dp[0], dp[1]) */
    /* flags: 0x8000 = response (QR=1), opcode 0, masked by FLAGS_MASK */
    dp[2] = 0x80; dp[3] = 0x00;
    /* num_queries = 1 (must be >0 and <= NDPI_MAX_DNS_REQUESTS) */
    dp[4] = 0x00; dp[5] = 0x01;
    /* num_answers = 1 (drives the answer loop -> getNameLength path) */
    dp[6] = 0x00; dp[7] = 0x01;
    /* authority_rrs = 0 */
    dp[8] = 0x00; dp[9] = 0x00;
    /* additional_rrs = 0 */
    dp[10] = 0x00; dp[11] = 0x00;
    /* Bytes 12.. are the question + answer section: label lengths,
       the terminating 0x00 position, and the answer name all come
       straight from the fuzzer so getNameLength can advance x to the
       packet tail before the unchecked rsp_type get16. */
  }

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!flow) { free(pkt); return 0; }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* ---- anchored call: drive the real dissector (reaches ndpi_search_dns ->
     search_valid_dns -> getNameLength -> get16 on the response/answer path) ---- */
  ndpi_protocol r1 = ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                                   (unsigned short)pkt_len,
                                                   0, src, dst);

  /* ---- NEW ROUTE: ndpi_detection_giveup is not called by the reference
     harness along this flow; invoke it to walk the guess/giveup region
     with the DNS-response flow state established above. ---- */
  {
    u_int8_t guessed = 0;
    ndpi_protocol r2 = ndpi_detection_giveup(ndpi_info_mod, flow, 1, &guessed);

    /* Oracle: giveup must never downgrade an already-detected app protocol
       to UNKNOWN silently while reporting it was NOT guessed. Any correct
       implementation that already settled on a protocol in r1 should keep
       a non-UNKNOWN result or explicitly flag a guess. */
    if (r1.app_protocol != NDPI_PROTOCOL_UNKNOWN
        && r2.app_protocol == NDPI_PROTOCOL_UNKNOWN
        && guessed == 0) {
      fprintf(stderr,
              "[oracle:dns_giveup_downgrade] detected app=%u lost to UNKNOWN "
              "without guess flag\n", (unsigned)r1.app_protocol);
      abort();
    }
  }

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
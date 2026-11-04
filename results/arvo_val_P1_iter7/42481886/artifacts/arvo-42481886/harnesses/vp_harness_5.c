#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src;
static struct ndpi_id_struct *dst;

/* DSI/AFP header is 16 bytes: flags(1) command(1) requestID(2) off/err(4) length(4) reserved(4) */
#define AFP_HDR_LEN 16
#define AFP_PORT 548

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /* Need enough fuzz bytes to fill the AFP header fields we carve. */
  if (size < AFP_HDR_LEN + 4)
    return 0;

  /*
   * Build a minimal, length-consistent IPv4 + TCP packet carrying an AFP/DSI
   * payload that is EXACTLY sizeof(afpHeader) long. This drives
   * check_ndpi_tcp_flow_func -> ndpi_search_afp along the fixed-offset read
   * path, where get_u_int16/32 at offsets 0,2,4,8,12,16 are only partially
   * guarded. The fuzzer owns the AFP header bytes (flags/command/reserved/
   * length), so it can violate the >= sizeof(afpHeader)+ntohl(length) and
   * >=22 assumptions with short/attacker-controlled fields.
   *
   * We deliberately keep the TCP payload tiny (== AFP_HDR_LEN) and the port
   * fixed to the AFP well-known port 548, so the dispatch targets AFP and we
   * stay clear of the unrelated large-payload soulseek over-read path.
   */

  const unsigned int ip_hdr_len = 20;
  const unsigned int tcp_hdr_len = 20;
  const unsigned int payload_len = AFP_HDR_LEN;
  const unsigned int total_len = ip_hdr_len + tcp_hdr_len + payload_len;

  unsigned char *pkt = (unsigned char *)malloc(total_len);
  if (!pkt)
    return 0;
  memset(pkt, 0, total_len);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                 /* DSCP/ECN */
  pkt[2] = (unsigned char)(total_len >> 8);   /* total length (consistent) */
  pkt[3] = (unsigned char)(total_len & 0xff);
  pkt[4] = 0x00; pkt[5] = 0x00;  /* identification */
  pkt[6] = 0x40; pkt[7] = 0x00;  /* flags/frag */
  pkt[8] = 0x40;                 /* TTL */
  pkt[9] = 0x06;                 /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;/* checksum (unchecked by nDPI) */
  /* src/dst addrs - leave some variability driven by fuzz bytes */
  pkt[12] = data[0]; pkt[13] = data[1]; pkt[14] = 0x00; pkt[15] = 0x01;
  pkt[16] = data[2]; pkt[17] = data[3]; pkt[18] = 0x00; pkt[19] = 0x02;

  /* ---- TCP header ---- */
  unsigned int to = ip_hdr_len;
  /* source port: let the fuzzer choose (could be AFP or arbitrary) */
  pkt[to + 0] = data[4];
  pkt[to + 1] = data[5];
  /* destination port: AFP/DSI well-known port 548 to steer dispatch to AFP */
  pkt[to + 2] = (unsigned char)(AFP_PORT >> 8);
  pkt[to + 3] = (unsigned char)(AFP_PORT & 0xff);
  /* seq */
  pkt[to + 4] = 0x00; pkt[to + 5] = 0x00; pkt[to + 6] = 0x00; pkt[to + 7] = 0x01;
  /* ack */
  pkt[to + 8] = 0x00; pkt[to + 9] = 0x00; pkt[to + 10] = 0x00; pkt[to + 11] = 0x00;
  pkt[to + 12] = 0x50;           /* data offset = 5 (20 bytes), no flags hi */
  pkt[to + 13] = 0x18;           /* PSH+ACK */
  pkt[to + 14] = 0xff; pkt[to + 15] = 0xff; /* window */
  pkt[to + 16] = 0x00; pkt[to + 17] = 0x00; /* checksum */
  pkt[to + 18] = 0x00; pkt[to + 19] = 0x00; /* urgent ptr */

  /* ---- AFP/DSI payload (exactly sizeof(afpHeader) = 16 bytes) ---- */
  unsigned int po = ip_hdr_len + tcp_hdr_len;
  /*
   * Fill the AFP header fields directly from fuzz bytes so the fuzzer can
   * explore flags<=1, command 1..8, reserved==0, and an attacker-controlled
   * length field that the dissector trusts in
   * (payload_packet_len >= sizeof(afpHeader)+ntohl(h->length)).
   */
  for (unsigned int i = 0; i < payload_len && (size_t)(i) < size; i++)
    pkt[po + i] = data[i];

  /*
   * Bias some of the header toward passing the DSI branch checks, while still
   * letting the fuzzer mutate around them. We nudge flags into {0,1} and
   * command into {1..8} roughly half the time, controlled by a fuzz byte.
   */
  {
    unsigned char mode = data[AFP_HDR_LEN]; /* extra carved control byte */
    if (mode & 0x01) {
      pkt[po + 0] = (unsigned char)(data[AFP_HDR_LEN + 1] & 0x01); /* flags 0/1 */
      pkt[po + 1] = (unsigned char)(1 + (data[AFP_HDR_LEN + 2] % 8)); /* command 1..8 */
      pkt[po + 12] = pkt[po + 13] = pkt[po + 14] = pkt[po + 15] = 0; /* reserved=0 */
    }
    /* else: leave fully fuzzer-controlled to hit the fixed-offset reads
       (DSI OpenSession branch, get_u_int16 at offset 16, etc.). */
  }

  /* Drive the real public API end-to-end. On the fixed build this returns
     cleanly and lets the fuzzer explore the AFP dissector; on a build where
     the fixed-offset AFP reads are still unchecked, this over-reads inside
     ndpi_search_afp. */
  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow) {
    memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
    memset(src, 0, SIZEOF_ID_STRUCT);
    memset(dst, 0, SIZEOF_ID_STRUCT);

    ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt,
                                  (unsigned short)total_len, 0, src, dst);

    /* Open an additional route: force a detection give-up pass over the same
       parsed flow state. This exercises ndpi_detection_giveup /
       ndpi_guess_host_protocol_id machinery on the AFP-dispatched flow, a
       call the AFP-focused route would not otherwise make. */
    {
      u_int8_t guessed = 0;
      ndpi_detection_giveup(ndpi_info_mod, ndpi_flow, 1, &guessed);
    }

    ndpi_free_flow(ndpi_flow);
  }

  free(pkt);
  return 0;
}
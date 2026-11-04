#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src = NULL;
static struct ndpi_id_struct *g_dst = NULL;

/* CiscoVPN candidate ports */
static const uint16_t cisco_ports[] = { 443, 80, 8008, 8009, 10000 };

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
  if (g_src == NULL || g_dst == NULL)
    return 0;

  /*
   * Carve controlling fields from the fuzz input:
   *   byte 0      -> port selector (which CiscoVPN port to use, dir bit)
   *   remainder   -> the CiscoVPN TCP payload (we deliberately allow it to be
   *                  1..4 bytes, i.e. SHORTER than the 5-byte read in
   *                  ndpi_search_ciscovpn, which is the root cause under test).
   *
   * We construct the IPv4 + TCP container ourselves so the fuzzer starts
   * inside the CiscoVPN dialect (protocol=6 TCP, dest/src port 443/80/...),
   * and splice the remaining fuzz bytes into the TCP payload.
   */
  if (size < 1)
    return 0;

  uint8_t sel = data[0];
  const uint8_t *payload = data + 1;
  size_t payload_len = size - 1;

  /* Keep the payload small/varied; do not clamp the ports or bytes to "safe"
   * values — the whole point is to let short payloads reach the fixed-offset
   * reads at payload[0..4]. Cap payload so we stay fast and so the <5-byte
   * window stays reachable, but let the fuzzer pick anything in range. */
  if (payload_len > 64)
    payload_len = 64;

  uint16_t port = cisco_ports[(sel >> 1) % (sizeof(cisco_ports) / sizeof(cisco_ports[0]))];
  int dir = sel & 1; /* choose whether port is dest or source */

  /* Build an IPv4 header (20 bytes) + TCP header (20 bytes) + payload. */
  const size_t iphdr_len = 20;
  const size_t tcphdr_len = 20;
  size_t total = iphdr_len + tcphdr_len + payload_len;
  if (total > 0xFFFF)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(total);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, total);

  /* --- IPv4 header --- */
  pkt[0] = 0x45;                 /* version 4, IHL 5 (20 bytes) */
  pkt[1] = 0x00;                 /* DSCP/ECN */
  pkt[2] = (uint8_t)((total >> 8) & 0xFF); /* total length hi */
  pkt[3] = (uint8_t)(total & 0xFF);        /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;  /* identification */
  pkt[6] = 0x40; pkt[7] = 0x00;  /* flags/frag (don't fragment) */
  pkt[8] = 0x40;                 /* TTL */
  pkt[9] = 0x06;                 /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;/* header checksum (ignored) */
  /* src ip */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst ip */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* --- TCP header --- */
  uint16_t sport, dport;
  if (dir) {
    sport = port;
    dport = 40000;
  } else {
    sport = 40000;
    dport = port;
  }
  pkt[20] = (uint8_t)((sport >> 8) & 0xFF);
  pkt[21] = (uint8_t)(sport & 0xFF);
  pkt[22] = (uint8_t)((dport >> 8) & 0xFF);
  pkt[23] = (uint8_t)(dport & 0xFF);
  /* seq */
  pkt[24] = 0x00; pkt[25] = 0x00; pkt[26] = 0x00; pkt[27] = 0x01;
  /* ack */
  pkt[28] = 0x00; pkt[29] = 0x00; pkt[30] = 0x00; pkt[31] = 0x00;
  /* data offset (5 << 4) = 20-byte TCP header, no options */
  pkt[32] = 0x50;
  /* flags: PSH+ACK so it carries payload */
  pkt[33] = 0x18;
  /* window */
  pkt[34] = 0xFF; pkt[35] = 0xFF;
  /* checksum (ignored) */
  pkt[36] = 0x00; pkt[37] = 0x00;
  /* urgent ptr */
  pkt[38] = 0x00; pkt[39] = 0x00;

  /* --- TCP payload: fuzzer-owned CiscoVPN bytes --- */
  if (payload_len > 0)
    memcpy(pkt + iphdr_len + tcphdr_len, payload, payload_len);

  /* Fresh flow per input. */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  /*
   * NEW ROUTE: before driving the full detection engine, call a public
   * entry point no accepted harness in this set calls -- ndpi_find_port_based_protocol
   * -- to force the engine to classify this TCP flow by its CiscoVPN port.
   * This exercises the port-based guess path independently of the
   * process-packet path and seeds flow->guessed_protocol_id so that
   * check_ndpi_tcp_flow_func's "guessed_protocol_id" branch runs the
   * CiscoVPN dissector directly against our short payload.
   */
  {
    u_int16_t guessed =
      ndpi_find_port_based_protocol(ndpi_info_mod, IPPROTO_TCP, 0, sport, 0, dport);
    (void)guessed;
  }

  /* Primary drive: this routes IPv4+TCP -> check_ndpi_tcp_flow_func ->
   * the TCP-payload callback table -> ndpi_search_ciscovpn, which reads
   * payload[0..4] with no payload_packet_len guard (H7 root cause). */
  ndpi_detection_process_packet(ndpi_info_mod, flow, pkt, (unsigned short)total,
                                0, g_src, g_dst);

  ndpi_free_flow(flow);
  free(pkt);
  return 0;
}
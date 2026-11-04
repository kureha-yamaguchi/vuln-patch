#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Globals expected by reader_util.c (same as reference harness) */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

static int bufferToFile(const char *name, const uint8_t *Data, size_t Size) {
  FILE *fd;
  if (remove(name) != 0) {
    if (errno != ENOENT) {
      return -1;
    }
  }
  fd = fopen(name, "wb");
  if (fd == NULL) {
    return -2;
  }
  if (fwrite(Data, 1, Size, fd) != Size) {
    fclose(fd);
    return -3;
  }
  fclose(fd);
  return 0;
}

/*
 * H2 exploration: after the normal pcap replay (which keeps the exact
 * PoC byte-to-API mapping), we synthesize an Ookla '<policy-file-request/>'
 * TCP packet and push it directly through ndpi_detection_process_packet on
 * a freshly allocated flow whose per-packet line descriptors may still carry
 * stale ptr/len from an earlier parse. This drives the ookla_found branch of
 * ndpi_check_http_tcp -> ndpi_int_http_add_connection -> ndpi_http_check_content.
 */
static void explore_ookla_path(struct ndpi_workflow *workflow,
                               const uint8_t *data, size_t size) {
  struct ndpi_detection_module_struct *ndpi_struct;
  struct ndpi_flow_struct *flow;
  struct ndpi_id_struct *src, *dst;
  u_int8_t *pkt;
  size_t ip_total;
  struct ndpi_iphdr *iph;
  struct ndpi_tcphdr {
    u_int16_t source;
    u_int16_t dest;
    u_int32_t seq;
    u_int32_t ack_seq;
    u_int16_t res_doff;
    u_int16_t window;
    u_int16_t check;
    u_int16_t urg_ptr;
  } *tcp;
  u_int8_t *tcp_payload;
  const char policy[] = "<policy-file-request/>"; /* 22 chars + NUL = 23 bytes memcmp */
  const size_t ippart = 20;  /* IPv4 header, no options */
  const size_t tcppart = 20; /* TCP header, no options */
  const size_t paylen = sizeof(policy); /* 23 bytes, matches ndpi_check_http_tcp */

  if (workflow == NULL || workflow->ndpi_struct == NULL)
    return;
  ndpi_struct = workflow->ndpi_struct;

  /* Ensure the ookla LRU cache path is exercised too */
  /* (ndpi_check_http_tcp will lazily init it, but prime a sibling route) */
  (void)ndpi_lru_cache_init; /* referenced symbol */

  ip_total = ippart + tcppart + paylen;

  pkt = (u_int8_t *)calloc(1, ip_total);
  if (pkt == NULL)
    return;

  /* Build a minimal IPv4 header */
  iph = (struct ndpi_iphdr *)pkt;
  iph->ihl = 5;
  iph->version = 4;
  iph->tos = 0;
  iph->tot_len = htons((u_int16_t)ip_total);
  /* carve id/ttl from fuzz bytes to let the fuzzer vary the flow key */
  iph->id = (size >= 2) ? htons((u_int16_t)((data[0] << 8) | data[1])) : 0;
  iph->frag_off = 0;
  iph->ttl = (size >= 3) ? data[2] : 64;
  iph->protocol = 6; /* TCP */
  iph->check = 0;
  /* Let the fuzzer control addresses (the flow 5-tuple) */
  if (size >= 11) {
    memcpy(&iph->saddr, data + 3, 4);
    memcpy(&iph->daddr, data + 7, 4);
  } else {
    iph->saddr = htonl(0x0a000001);
    iph->daddr = htonl(0x0a000002);
  }

  /* Build the TCP header */
  tcp = (struct ndpi_tcphdr *)(pkt + ippart);
  /* carve ports from fuzz bytes; include 8080 reachability for ookla cache */
  if (size >= 15) {
    tcp->source = htons((u_int16_t)((data[11] << 8) | data[12]));
    tcp->dest = htons((u_int16_t)((data[13] << 8) | data[14]));
  } else {
    tcp->source = htons(12345);
    tcp->dest = htons(8080);
  }
  tcp->seq = 0;
  tcp->ack_seq = 0;
  /* data offset = 5 (20 bytes), in high nibble of first byte of res_doff */
  tcp->res_doff = htons((u_int16_t)(5 << 12));
  tcp->window = htons(65535);
  tcp->check = 0;
  tcp->urg_ptr = 0;

  /* TCP payload: exactly the Ookla policy-file request */
  tcp_payload = pkt + ippart + tcppart;
  memcpy(tcp_payload, policy, paylen);

  /* Allocate a flow + ids. Use library allocators so teardown is consistent. */
  flow = (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL) {
    free(pkt);
    return;
  }
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  src = (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  dst = (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  if (src == NULL || dst == NULL) {
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    ndpi_free_flow(flow);
    free(pkt);
    return;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /*
   * First pass: feed an HTTP-looking packet to fill per-flow line descriptors.
   * We reuse the fuzzer's payload bytes as a pseudo-HTTP request packet so that
   * ndpi_parse_packet_line_info populates header line descriptors (including
   * content_disposition_line) which are NOT cleared on reset. This sets up the
   * stale-pointer precondition for the ookla_found path.
   */
  if (size > ip_total + 1) {
    size_t first_total = ippart + tcppart + (size - 1);
    /* cap to a sane size */
    if (first_total > 2000) first_total = 2000;
    {
      u_int8_t *fpkt = (u_int8_t *)calloc(1, first_total);
      if (fpkt != NULL) {
        struct ndpi_iphdr *fiph = (struct ndpi_iphdr *)fpkt;
        struct ndpi_tcphdr *ftcp;
        size_t fpaylen = first_total - ippart - tcppart;
        memcpy(fpkt, pkt, ippart + tcppart); /* same 5-tuple header */
        fiph->tot_len = htons((u_int16_t)first_total);
        ftcp = (struct ndpi_tcphdr *)(fpkt + ippart);
        ftcp->res_doff = htons((u_int16_t)(5 << 12));
        /* splice fuzz bytes as the HTTP-ish payload */
        memcpy(fpkt + ippart + tcppart, data, fpaylen);
        ndpi_detection_process_packet(ndpi_struct, flow, fpkt,
                                      (unsigned short)first_total,
                                      1 /* tick */, src, dst);
        free(fpkt);
      }
    }
  }

  /*
   * Second pass: the Ookla policy-file request on the SAME flow. If the flow
   * is not yet detected and http_stage==0, ndpi_check_http_tcp takes the
   * ookla_found branch -> ndpi_int_http_add_connection -> ndpi_http_check_content,
   * which trusts content_line/content_disposition_line left from the first pass.
   */
  ndpi_detection_process_packet(ndpi_struct, flow, pkt,
                                (unsigned short)ip_total,
                                2 /* tick */, src, dst);

  /* Also run give-up to exercise ndpi_detection_giveup on this flow. */
  {
    u_int8_t guessed = 0;
    (void)ndpi_detection_giveup(ndpi_struct, flow, 1, &guessed);
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_free_flow(flow);
  free(pkt);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;
  struct ndpi_workflow *workflow;

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) {
      return 1;
    }
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /* EXACT PoC byte-to-API mapping: raw bytes -> pcap file -> replay. */
  if (bufferToFile("/tmp/fuzz.pcap", data, size) != 0)
    return 0;

  pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
  if (pkts == NULL) {
    return 0;
  }

  workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) {
    pcap_close(pkts);
    return 0;
  }

  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);
  memset(workflow->stats.protocol_counter, 0,
         sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0,
         sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0,
         sizeof(workflow->stats.protocol_flows));
  ndpi_finalize_initalization(workflow->ndpi_struct);

  /* Anchor: replay the PoC packets exactly like the reference harness. */
  r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    uint8_t *packet_checked = malloc(header->caplen);
    if (packet_checked == NULL)
      break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  /* Explore H2 (Ookla policy-file request) around the same input bytes. */
  explore_ookla_path(workflow, data, size);

  ndpi_workflow_free(workflow);
  pcap_close(pkts);

  return 0;
}
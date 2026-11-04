#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

int bufferToFile(const char * name, const uint8_t *Data, size_t Size) {
  FILE * fd;
  if (remove(name) != 0) {
    if (errno != ENOENT) {
      return -1;
    }
  }
  fd = fopen(name, "wb");
  if (fd == NULL) {
    return -2;
  }
  if (fwrite (Data, 1, Size, fd) != Size) {
    fclose(fd);
    return -3;
  }
  fclose(fd);
  return 0;
}

/*
 * Walk every flow in the workflow's flow trees and call the public
 * ndpi_detection_giveup() entry point on each one. This opens a NEW ROUTE
 * into the HTTP region's sibling helpers (ndpi_guess_host_protocol_id,
 * ndpi_fill_protocol_category, ndpi_reconcile_protocols ...) which the
 * accepted harnesses never exercise, and it probes the same stale-line
 * descriptor root cause from the giveup direction: after check_extra_packets
 * processing, content_line/content_disposition_line descriptors may still
 * point at freed packet buffers, and giveup's category/host inference re-reads
 * flow state produced by those descriptors.
 */
static void giveup_walker(const void *node, ndpi_VISIT which, int depth, void *user_data) {
  struct ndpi_workflow *workflow = (struct ndpi_workflow *)user_data;
  struct ndpi_flow_info *flow;

  if ((which == ndpi_preorder) || (which == ndpi_leaf)) {
    flow = *(struct ndpi_flow_info **) node;
    if (flow != NULL && flow->ndpi_flow != NULL) {
      u_int8_t proto_was_guessed = 0;
      /* public API not called by any accepted harness */
      ndpi_protocol p = ndpi_detection_giveup(workflow->ndpi_struct,
                                              flow->ndpi_flow,
                                              1 /* enable_guess */,
                                              &proto_was_guessed);
      /* Oracle: giveup must never report a category outside the valid range. */
      if ((int)p.category < 0 || (int)p.category >= NDPI_PROTOCOL_NUM_CATEGORIES) {
        fprintf(stderr, "[oracle:giveup-category] out-of-range category %d\n",
                (int)p.category);
        abort();
      }
    }
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  pcap_t * pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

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

  /* Keep the reference byte-to-API mapping EXACTLY so the recorded PoC still
     reaches ndpi_workflow_process_packet / the extra-packet HTTP path. */
  bufferToFile("/tmp/fuzz.pcap", Data, Size);

  pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
  if (pkts == NULL) {
    return 0;
  }

  struct ndpi_workflow * workflow = ndpi_workflow_init(prefs, pkts);
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);
  memset(workflow->stats.protocol_counter, 0,
         sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0,
         sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0,
         sizeof(workflow->stats.protocol_flows));
  ndpi_finalize_initalization(workflow->ndpi_struct);

  r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    uint8_t *packet_checked = malloc(header->caplen);
    if (packet_checked == NULL) break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  /* NEW ROUTE: after all packets are processed, drive each flow through the
     public ndpi_detection_giveup() entry point. This enters region helpers
     (host/category guessing, protocol reconciliation) that no accepted
     harness exercises, probing the same stale line-descriptor root cause. */
  if (workflow->ndpi_flows_root != NULL) {
    u_int32_t i;
    for (i = 0; i < workflow->prefs.num_roots; i++) {
      ndpi_twalk(workflow->ndpi_flows_root[i], giveup_walker, workflow);
    }
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);

  return 0;
}
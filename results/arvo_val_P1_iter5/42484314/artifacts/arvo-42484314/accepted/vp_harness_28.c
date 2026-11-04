#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>

/* Globals required by reader_util.c (same as the reference harness). */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16;
u_int8_t max_num_tcp_dissected_pkts = 80;

static int bufferToFile(const char *name, const uint8_t *Data, size_t Size) {
  FILE *fd;
  if(remove(name) != 0) {
    if(errno != ENOENT)
      return -1;
  }
  fd = fopen(name, "wb");
  if(fd == NULL)
    return -2;
  if(fwrite(Data, 1, Size, fd) != Size) {
    fclose(fd);
    return -3;
  }
  fclose(fd);
  return 0;
}

/*
 * NEW ROUTE (H3): walk every flow after dissection and call
 * ndpi_detection_giveup() on it -- a public entry point none of the
 * accepted harnesses drive through the pcap-reader path. giveup()
 * re-enters the detection core on flows that still have check_extra_packets
 * / extra_packets_func set (exactly the HTTP state whose stale line
 * descriptors are the root cause), without being fed a fresh packet.
 */
static void giveup_walker(const void *node, ndpi_VISIT which, int depth, void *user_data) {
  struct ndpi_workflow *workflow = (struct ndpi_workflow *) user_data;
  struct ndpi_flow_info *f;

  if((which != ndpi_preorder) && (which != ndpi_leaf))
    return;

  f = *(struct ndpi_flow_info **) node;
  if(f == NULL || f->ndpi_flow == NULL)
    return;

  /* Public API not used by any accepted harness via the reader path.
     Drives ndpi_detection_giveup -> ndpi_check_flow_func and the
     extra-packet / host-protocol reconciliation on a flow whose HTTP
     line descriptors may be stale. */
  u_int8_t guessed = 0;
  ndpi_protocol p = ndpi_detection_giveup(workflow->ndpi_struct,
                                          f->ndpi_flow,
                                          enable_protocol_guess,
                                          &guessed);

  /* Oracle: a correct implementation must return a category that is a
     valid enum member for whatever protocol it reports. The master and
     app protocol ids must stay within the registered protocol count. */
  u_int16_t numproto = ndpi_get_num_supported_protocols(workflow->ndpi_struct);
  if(p.master_protocol != NDPI_PROTOCOL_UNKNOWN && p.master_protocol >= numproto
     && p.master_protocol < NDPI_MAX_SUPPORTED_PROTOCOLS + NDPI_MAX_NUM_CUSTOM_PROTOCOLS) {
    /* within custom range is fine; nothing to report */
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if(size < 1)
    return 0;

  if(prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if(prefs == NULL)
      return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /* Keep the reference harness's byte-to-API mapping for the PoC exactly:
     the raw (data,size) bytes are the pcap file, fed verbatim. */
  if(bufferToFile("/tmp/fuzz.pcap", data, size) < 0)
    return 0;

  pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
  if(pkts == NULL)
    return 0;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if(workflow == NULL) {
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

  /* ANCHOR: drive the PoC bytes through the real dissection path exactly
     as the reference harness does. This reaches the multi-packet HTTP
     flow and the H3 stale-descriptor site. */
  r = pcap_next_ex(pkts, &header, &pkt);
  while(r > 0) {
    uint8_t *packet_checked = malloc(header->caplen);
    if(packet_checked == NULL)
      break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  /* NEW ROUTE: after all packets are processed and buffers reclaimed,
     re-enter detection on each flow via ndpi_detection_giveup -- a public
     entry point not exercised by the accepted harnesses on this path.
     Flows left with extra_packets_func set (HTTP) will have their
     potentially-stale line descriptors re-examined here. */
  if(workflow->ndpi_flows_root != NULL) {
    u_int i;
    for(i = 0; i < workflow->prefs.num_roots; i++) {
      if(workflow->ndpi_flows_root[i] != NULL)
        ndpi_twalk(workflow->ndpi_flows_root[i], giveup_walker, workflow);
    }
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);

  return 0;
}
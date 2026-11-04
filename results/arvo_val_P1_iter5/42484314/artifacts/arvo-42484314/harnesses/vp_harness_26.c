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

/* Global pointer so the ndpi_twalk callback can reach the detection module. */
static struct ndpi_detection_module_struct *g_ndpi_struct = NULL;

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
 * ndpi_twalk callback: for each flow discovered by the reader, drive the
 * SAME parsed per-flow state through ndpi_detection_giveup -- a public
 * entry point the reference harness never calls. giveup reconciles and
 * re-guesses the protocol using flow fields that may still reference the
 * stale, freed per-packet line descriptors (the H3 root cause: header
 * descriptors left set by ndpi_parse_packet_line_info and not cleared by
 * ndpi_reset_packet_line_info). This opens a different route into the
 * region than ndpi_detection_process_packet / ndpi_process_extra_packet.
 */
static void flow_giveup_walker(const void *node, ndpi_VISIT which, int depth, void *user_data) {
  (void)depth;
  (void)user_data;

  if ((which == ndpi_preorder) || (which == ndpi_leaf)) {
    struct ndpi_flow_info *finfo = *(struct ndpi_flow_info **)node;
    if (finfo == NULL || g_ndpi_struct == NULL)
      return;

    if (finfo->ndpi_flow != NULL) {
      u_int8_t guessed = 0;
      ndpi_protocol before;
      ndpi_protocol after;

      /* Snapshot the already-detected protocol stack. */
      before.master_protocol = finfo->ndpi_flow->detected_protocol_stack[1];
      before.app_protocol    = finfo->ndpi_flow->detected_protocol_stack[0];
      before.category        = finfo->ndpi_flow->category;

      /* Public entry point not used by the reference harness. This reads
         flow state (host_server_name, http fields, line descriptors) that
         H3's root cause can leave pointing at freed packet memory. */
      after = ndpi_detection_giveup(g_ndpi_struct, finfo->ndpi_flow,
                                    enable_protocol_guess, &guessed);

      /* Oracle: giveup must never REGRESS an already-firmly-detected
         protocol back to UNKNOWN. If detection was already complete
         (both stack entries known) a correct giveup only refines it;
         turning a known app protocol into UNKNOWN indicates giveup read
         inconsistent / stale flow state. */
      if (before.app_protocol != NDPI_PROTOCOL_UNKNOWN &&
          before.master_protocol != NDPI_PROTOCOL_UNKNOWN &&
          after.app_protocol == NDPI_PROTOCOL_UNKNOWN &&
          after.master_protocol == NDPI_PROTOCOL_UNKNOWN) {
        fprintf(stderr,
                "[oracle:giveup-regression] detected (%u/%u) -> UNKNOWN after giveup\n",
                (unsigned)before.master_protocol, (unsigned)before.app_protocol);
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

  /* Keep the reference harness's exact byte-to-API mapping so the recorded
     PoC still drives the same multi-packet HTTP flow through the dissector. */
  if (bufferToFile("/tmp/fuzz.pcap", Data, Size) < 0)
    return 0;

  pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
  if (pkts == NULL) {
    return 0;
  }

  struct ndpi_workflow * workflow = ndpi_workflow_init(prefs, pkts);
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

  /* Primary route: identical to the reference harness. This is where the
     recorded PoC triggers the extra-packet HTTP path and reads the stale
     content_disposition_line descriptor. */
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

  /* NEW ROUTE: after all packets are processed (and any per-packet buffers
     freed), walk every flow and drive its parsed state through the public
     ndpi_detection_giveup entry point -- a path the reference harness never
     exercises. If H3's stale descriptors survive here they are read along a
     different call chain than ndpi_detection_process_packet. */
  g_ndpi_struct = workflow->ndpi_struct;
  if (workflow->ndpi_flows_root != NULL) {
    u_int i;
    for (i = 0; i < workflow->prefs.num_roots; i++) {
      if (workflow->ndpi_flows_root[i] != NULL)
        ndpi_twalk(workflow->ndpi_flows_root[i], flow_giveup_walker, NULL);
    }
  }
  g_ndpi_struct = NULL;

  ndpi_workflow_free(workflow);
  pcap_close(pkts);

  return 0;
}
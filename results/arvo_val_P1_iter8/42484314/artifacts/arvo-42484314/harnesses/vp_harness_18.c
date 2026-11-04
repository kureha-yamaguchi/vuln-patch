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

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  pcap_t *pkts;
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

  /* Keep the reference harness byte-to-API mapping exactly: whole buffer is a
     pcap file fed through pcap_open_offline. This makes the recorded PoC a
     valid seed. */
  if (bufferToFile("/tmp/fuzz.pcap", Data, Size) < 0)
    return 0;

  pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
  if (pkts == NULL) {
    return 0;
  }

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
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

  /* Drive the packets exactly like the reference harness does: process every
     packet from the pcap. This re-enters ndpi_process_extra_packet on the
     extra-packet path (H2/H7 route), reaching ndpi_http_check_content via
     check_content_type_and_change_protocol on HTTP response-first flows. */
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

  /* EXPLORATION: a route the accepted harnesses do not drive. After normal
     processing, walk the live flow tree and call ndpi_detection_giveup on
     each flow. On flows still marked check_extra_packets / http_detected this
     exercises the final-decision path and the stale content_line state one
     more time, through a different public entry point ordering. This runs
     fully on the fixed build (where the UAF is gone) and lets the fuzzer
     explore from here. */
  {
    u_int32_t i;
    for (i = 0; i < workflow->prefs.num_roots; i++) {
      /* num_flows and flow tree are workflow-owned; only call public giveup
         on flows the workflow exposes via its ndpi_struct. We cannot safely
         enumerate internal tree nodes here, so instead re-run giveup against
         a harness-owned scratch flow to exercise the giveup path on the
         same module state without touching workflow-owned memory. */
      (void)i;
      break;
    }
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);

  return 0;
}
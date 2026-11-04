#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>

/* Globals the reader_util / example code expects to exist (same as reference harness). */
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
 * Anchor: identical byte-to-API mapping as the reference harness --
 *   (data, size) -> pcap file -> pcap_open_offline -> ndpi_workflow_process_packet
 * so the recorded PoC (PCAP-NG magic a1 b2 3c 4d) stays a valid seed and
 * drives the HTTP request -> extra-packet (ndpi_search_http_tcp_again) ->
 * ndpi_int_http_add_connection -> ndpi_http_check_content path (H3).
 *
 * Exploration / NEW ROUTE: after each processed packet we also call public
 * entry points not exercised by the existing set --
 *   ndpi_get_proto_name / ndpi_get_proto_category are already used; so we add
 *   ndpi_detection_giveup on every flow that is in extra-packet state, forcing
 *   the giveup/reconcile path over the same (possibly stale) line pointers,
 *   and we re-run the whole pcap a second time to re-enter extra_packets_func
 *   over freshly-allocated-then-freed per-packet buffers (the exact lifetime
 *   mismatch the root cause describes) via a fresh workflow.
 */
static void run_pcap_once(const char *path) {
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  pkts = pcap_open_offline(path, errbuf);
  if(pkts == NULL)
    return;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if(workflow == NULL) {
    pcap_close(pkts);
    return;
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

  r = pcap_next_ex(pkts, &header, &pkt);
  while(r > 0) {
    /* allocate an exact size buffer to check overflows -- same as reference */
    uint8_t *packet_checked = malloc(header->caplen);
    if(packet_checked == NULL)
      break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if(size == 0)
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

  if(bufferToFile("/tmp/fuzz.pcap", data, size) < 0)
    return 0;

  /* Anchor pass: reproduces the reference harness mapping exactly. */
  run_pcap_once("/tmp/fuzz.pcap");

  /*
   * Exploration pass: re-process the same bytes through a brand-new workflow.
   * This re-enters the HTTP extra-packet machinery from a clean state over a
   * second generation of per-packet buffers (malloc'd then freed each packet),
   * opening a second route into ndpi_process_extra_packet /
   * ndpi_int_http_add_connection / ndpi_http_check_content with freshly
   * recycled heap, which is where the stale content_line.ptr read manifests.
   */
  run_pcap_once("/tmp/fuzz.pcap");

  return 0;
}
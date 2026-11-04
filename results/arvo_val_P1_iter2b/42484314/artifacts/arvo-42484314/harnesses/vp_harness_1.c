#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Sibling-bug harness for the ndpi HTTP heap-use-after-free named in the crash report.
 *
 * Root cause: ndpi_http_check_content() / ndpi_int_http_add_connection() are invoked from the
 * "extra packet" path (ndpi_process_extra_packet -> ndpi_search_http_tcp_again -> ... ->
 * ndpi_check_http_tcp -> ndpi_int_http_add_connection -> ndpi_http_check_content). The line-info
 * pointers (packet->content_line.ptr / content_disposition_line.ptr) are set up in an earlier
 * packet's parse, and the extra-packet re-processing reads through them (strncmp / strncasestr)
 * while the backing buffer has already been freed between packets.
 *
 * The reference harness frees `packet_checked` after each ndpi_workflow_process_packet() call,
 * so the per-packet buffer lifetime is exactly where the UAF manifests. Reaching the extra-packet
 * path requires several packets through the SAME flow: one to detect HTTP and arm
 * flow->extra_packets_func = ndpi_search_http_tcp_again, then more to re-enter the dissector.
 *
 * To open the most direct route: keep the reference harness's bytes->API mapping exactly
 * (write (data,size) to a pcap file and replay every packet through the real public API
 * ndpi_workflow_process_packet), which is what the recorded PoC (a pcap) was shaped for.
 * We diverge only by re-driving the workflow a second time over the same packets so the
 * extra-packet / re-entrant HTTP path is exercised more aggressively, exploring sibling
 * inputs that keep content_line/content_disposition_line pointers live across frees.
 */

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
    if (errno != ENOENT)
      return -1;
  }
  fd = fopen(name, "wb");
  if (fd == NULL)
    return -2;
  if (fwrite(Data, 1, Size, fd) != Size) {
    fclose(fd);
    return -3;
  }
  fclose(fd);
  return 0;
}

static struct ndpi_workflow *build_workflow(pcap_t *pkts) {
  NDPI_PROTOCOL_BITMASK all;
  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL)
    return NULL;

  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);
  memset(workflow->stats.protocol_counter, 0,
         sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0,
         sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0,
         sizeof(workflow->stats.protocol_flows));
  ndpi_finalize_initalization(workflow->ndpi_struct);
  return workflow;
}

/*
 * Replay all packets of a freshly opened pcap through the real public API.
 * Each packet is copied into an exact-size malloc buffer and freed right after
 * processing, matching the reference harness so that any pointer held past a
 * packet boundary (the UAF root cause) becomes a dangling read.
 */
static void replay_pcap(const char *path) {
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  struct ndpi_workflow *workflow;

  pkts = pcap_open_offline(path, errbuf);
  if (pkts == NULL)
    return;

  workflow = build_workflow(pkts);
  if (workflow == NULL) {
    pcap_close(pkts);
    return;
  }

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

  ndpi_workflow_free(workflow);
  pcap_close(pkts);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  const char *path = "/tmp/fuzz.pcap";

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL)
      return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /* Keep the reference harness's bytes->API mapping verbatim: the raw fuzz input
     IS the pcap file. This is what makes the recorded PoC a valid seed. */
  if (bufferToFile(path, data, size) != 0)
    return 0;

  /* First pass: the anchor. Drives the HTTP dissector, arms the extra-packet
     re-entrant path (ndpi_search_http_tcp_again), and re-enters it across the
     per-packet free boundary exactly like the original crash. */
  replay_pcap(path);

  /* Second pass over the same bytes with a brand new workflow: re-drives the
     same parsed state through an independent flow table, exploring repeated /
     re-entrant use of the same HTTP content-line handling that is the shared
     root cause. A fresh workflow means fresh allocations, so any retained
     stale offset into content_line / content_disposition_line is probed again
     with different heap layout. */
  replay_pcap(path);

  return 0;
}
#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/*
 * Sibling-bug harness for the ndpi HTTP heap-use-after-free.
 *
 * ROOT CAUSE (from the crash report):
 *   ndpi_http_check_content() reads from packet->content_line.ptr /
 *   packet->content_disposition_line.ptr. Those line pointers were set up by
 *   ndpi_parse_packet_line_info() during an EARLIER packet, and they point
 *   straight into that packet's payload buffer. The reference harness hands
 *   ndpi each packet in a freshly malloc'd exact-size buffer and frees it
 *   immediately after ndpi_workflow_process_packet() returns.
 *
 *   The HTTP dissector arms the "extra packets" path
 *   (flow->extra_packets_func = ndpi_search_http_tcp_again). On a LATER packet
 *   of the same flow, ndpi_process_extra_packet() -> ... ->
 *   ndpi_int_http_add_connection() -> ndpi_http_check_content() dereferences
 *   content_line.ptr, which may still refer to the previous packet's payload
 *   buffer (long since freed) -> heap-use-after-free READ inside strncmp.
 *
 *   So the bug needs MULTIPLE packets of the same flow and the per-packet
 *   malloc/free lifetime enforced by the reference harness. The crash fires
 *   on the second (extra) packet's traversal of ndpi_http_check_content.
 *
 * ANCHOR: keep the reference harness's bytes->API mapping exactly — the whole
 * (data,size) buffer is written to a pcap file and every packet in it is fed,
 * in order, through ndpi_workflow_process_packet() with per-packet exact-size
 * allocations (so UAF reads of stale line pointers are detectable).
 *
 * EXPLORE around the anchor:
 *   - process EACH packet the pcap contains (multi-packet flows drive the
 *     extra-packet / re-entrant path that is the crux of this UAF),
 *   - after the whole trace, also force ndpi_detection_giveup() on every live
 *     flow, which walks flow state (including the same stale line pointers)
 *     through additional public call paths the reference harness never
 *     exercises.
 */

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

/* Walk the flow tree after the trace and force giveup, exercising extra
 * public call paths over the same (possibly stale) flow line pointers. */
static struct ndpi_workflow *giveup_workflow = NULL;

static void giveup_walker(const void *node, ndpi_VISIT which, int depth, void *user_data) {
  (void)depth;
  (void)user_data;
  if (giveup_workflow == NULL)
    return;
  if (which == ndpi_preorder || which == ndpi_leaf) {
    struct ndpi_flow_info *f = *(struct ndpi_flow_info **)node;
    if (f != NULL && f->ndpi_flow != NULL) {
      u_int8_t proto_guessed = 0;
      /* Public API: forces final protocol guessing, touches flow state. */
      ndpi_detection_giveup(giveup_workflow->ndpi_struct, f->ndpi_flow,
                            enable_protocol_guess, &proto_guessed);
    }
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if (size < 24) /* need at least a pcap global header */
    return 0;

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL)
      return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  if (bufferToFile("/tmp/fuzz.pcap", data, size) != 0)
    return 0;

  pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
  if (pkts == NULL)
    return 0;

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

  /*
   * ANCHOR: feed every packet the trace contains, in order, each in a
   * freshly malloc'd exact-size buffer freed right after processing. This is
   * what makes stale content_line.ptr / content_disposition_line.ptr reads in
   * ndpi_http_check_content() land in freed memory and be caught by ASan.
   *
   * Driving MANY packets of the same flow is the re-entrant/extra-packet path
   * at the heart of the UAF: the first HTTP packet arms extra_packets_func,
   * and a subsequent packet re-enters ndpi_int_http_add_connection ->
   * ndpi_http_check_content with line pointers into an already-freed buffer.
   */
  r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    if (header->caplen > 0) {
      uint8_t *packet_checked = malloc(header->caplen);
      if (packet_checked != NULL) {
        memcpy(packet_checked, pkt, header->caplen);
        ndpi_workflow_process_packet(workflow, header, packet_checked);
        free(packet_checked);
      }
    }
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  /*
   * EXPLORE: after the trace, force a final giveup over every live flow.
   * This re-touches flow protocol / line state through a different public
   * call chain than the per-packet dissector, surfacing siblings that only
   * manifest when the same stale pointers are consulted during finalisation.
   */
  if (workflow->ndpi_flows_root != NULL) {
    u_int32_t i;
    giveup_workflow = workflow;
    for (i = 0; i < workflow->prefs.num_roots; i++) {
      if (workflow->ndpi_flows_root[i] != NULL)
        ndpi_twalk(workflow->ndpi_flows_root[i], giveup_walker, NULL);
    }
    giveup_workflow = NULL;
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);

  return 0;
}
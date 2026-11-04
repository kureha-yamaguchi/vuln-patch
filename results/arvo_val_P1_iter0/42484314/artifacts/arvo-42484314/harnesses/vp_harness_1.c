#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

/* Globals expected by reader_util.c, same as the reference harness. */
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

/*
 * Root cause under test: ndpi_http_check_content() (and the extra-packet
 * re-entrant path ndpi_search_http_tcp_again) read from
 * packet->content_line.ptr / content_disposition_line.ptr, which point into
 * packet buffers that may have been freed between packets of the same flow.
 * The HTTP dissector stashes pointers into one packet's payload, then the
 * re-entrant extra-packet function dereferences them against a later packet,
 * yielding a heap-use-after-free in the strncmp over content_disposition.
 *
 * To reach this region we must:
 *   - feed a valid pcap (the PoC is a pcap, kept as-is: bytes -> file -> pcap),
 *   - run the workflow packet by packet so the HTTP dissector marks the flow
 *     for extra-packet processing and the re-entrant path runs on subsequent
 *     packets.
 *
 * This mirrors the reference harness's bytes->pcap mapping exactly (so the
 * recorded PoC remains a valid seed), but diverges by:
 *   - re-running the whole workflow a second time over the same carved input
 *     so re-entrant/extra-packet state is exercised repeatedly, and
 *   - allocating exact-size packet buffers (overflow / UAF detection) and
 *     freeing them aggressively between packets so stale content_line pointers
 *     into a freed buffer get caught.
 */

static void run_once(const uint8_t *Data, size_t Size) {
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if (bufferToFile("/tmp/fuzz.pcap", Data, Size) < 0)
    return;

  pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
  if (pkts == NULL)
    return;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) {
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
  while (r > 0) {
    /* exact-size buffer so sanitizer catches reads past caplen and any
     * dangling pointers into a previously-freed packet buffer. */
    uint8_t *packet_checked = malloc(header->caplen ? header->caplen : 1);
    if (packet_checked == NULL)
      break;
    if (header->caplen)
      memcpy(packet_checked, pkt, header->caplen);

    /* This drives ndpi_workflow_process_packet -> packet_processing ->
     * ndpi_detection_process_packet -> ndpi_process_extra_packet ->
     * ndpi_search_http_tcp_again -> ndpi_check_http_tcp ->
     * ndpi_int_http_add_connection -> ndpi_http_check_content -> strncmp. */
    ndpi_workflow_process_packet(workflow, header, packet_checked);

    /* Free immediately: if the dissector stashed a pointer into this buffer
     * for use on the next packet, the UAF will fire on the subsequent
     * extra-packet call. */
    free(packet_checked);

    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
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

  /* Anchor: process the carved input exactly as the reference harness does. */
  run_once(data, size);

  /* Explore: re-run to exercise re-entrant / repeated extra-packet state
   * against fresh allocations, catching UAFs that only surface when the same
   * flow state is replayed. */
  run_once(data, size);

  return 0;
}
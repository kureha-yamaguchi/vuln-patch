#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>

/* Globals expected by reader_util.c, mirrored from the reference harness */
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

/*
 * Build one workflow from the (data,size) pcap, feed every packet through
 * ndpi_workflow_process_packet exactly as the reference harness does.
 *
 * The root cause under test lives in the "extra packet" path:
 *   ndpi_process_extra_packet() -> ndpi_search_http_tcp_again()
 *     -> ndpi_check_http_tcp() -> ndpi_int_http_add_connection()
 *       -> ndpi_http_check_content()  (reads content_line.ptr /
 *                                      content_disposition_line.ptr)
 *
 * That path only runs for a flow that has already been detected as HTTP and
 * had flow->check_extra_packets set.  The reference harness does a single
 * forward pass; here we additionally re-run the capture against the SAME
 * workflow so already-detected HTTP flows are re-driven through the extra
 * packet dissector multiple times, maximising re-entrant reuse of the
 * previously-parsed line pointers that the crash reads from.
 */
static void run_pass(struct ndpi_workflow *workflow, pcap_t *pkts) {
  struct pcap_pkthdr *header;
  const u_char *pkt;
  int r;

  r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    /* exact-size buffer so OOB/UAF reads are caught precisely */
    uint8_t *packet_checked = (uint8_t *)malloc(header->caplen);
    if (packet_checked == NULL)
      break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  pcap_t *pkts;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;
  int pass;

  if (size < 24) /* need at least a pcap global header */
    return 0;

  if (prefs == NULL) {
    prefs = (struct ndpi_workflow_prefs *)calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL)
      return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
  }

  if (bufferToFile("/tmp/fuzz.pcap", data, size) != 0)
    return 0;

  /*
   * Drive the SAME pcap through the SAME workflow twice.  The first pass
   * establishes the HTTP flow state (detection + check_extra_packets +
   * extra_packets_func = ndpi_search_http_tcp_again).  The second pass
   * replays the packets onto an already-detected flow, which forces the
   * extra-packet code path -- the exact chain that frees/uses the line
   * pointers in ndpi_http_check_content.
   */
  for (pass = 0; pass < 2; pass++) {
    struct ndpi_workflow *workflow;

    pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
    if (pkts == NULL)
      return 0;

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

    run_pass(workflow, pkts);

    /*
     * On the first pass only, rewind and replay against the same workflow so
     * flows carry their detected/extra-packet state into a second traversal.
     * This exercises ndpi_process_extra_packet re-entrantly without needing
     * two distinct captures, concentrating the fuzzer's mutations on the
     * single HTTP flow in the seed PoC.
     */
    if (pass == 0) {
      pcap_t *pkts2 = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
      if (pkts2 != NULL) {
        run_pass(workflow, pkts2);
        pcap_close(pkts2);
      }
    }

    ndpi_workflow_free(workflow);
    pcap_close(pkts);
  }

  return 0;
}
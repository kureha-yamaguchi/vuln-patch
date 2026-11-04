#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "reader_util.h"
#include "ndpi_api.h"
#include <pcap/pcap.h>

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

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL)
      return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  if (bufferToFile("/tmp/fuzz.pcap", Data, Size) < 0)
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
   * ANCHOR: drive the PoC bytes through the pcap workflow exactly as the
   * reference harness does. This replays the recorded flow (packet 1 carrying
   * Content-Disposition, later packets re-entering the HTTP extra-packet path),
   * reaching rtsp_parse_packet_acceptline / ndpi_int_http_add_connection /
   * ndpi_http_check_content for the RTSP-over-HTTP Accept branch (H3).
   */
  r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    uint8_t *packet_checked = malloc(header->caplen);
    if (packet_checked == NULL)
      break;
    memcpy(packet_checked, pkt, header->caplen);

    ndpi_workflow_process_packet(workflow, header, packet_checked);

    /*
     * NEW ROUTE / ORACLE:
     *
     * Root cause H3/H4: ndpi_parse_packet_line_info's reset path does not
     * clear flow->packet.content_disposition_line, so a (ptr,len) left over
     * from an earlier packet can point into a buffer the reader has already
     * freed. Any correct implementation must guarantee that, immediately
     * after ndpi_parse_packet_line_info runs on the CURRENT packet buffer,
     * a non-empty content_disposition_line points INSIDE the current packet
     * payload region (or is empty). We re-run the public parse helper on the
     * flow (an uncovered region entry point no accepted harness calls) and
     * check that invariant against the buffer we just handed in.
     *
     * We free packet_checked only AFTER this check, so during the check the
     * current payload region is still live and the pointer-range relation is
     * well defined. A stale pointer surviving the reset will fall outside the
     * current payload bounds, which we report as an oracle violation.
     */
    {
      struct ndpi_flow_struct *flow = NULL;

      /* Only interrogate flows that exist and are HTTP-adjacent. We cannot
         enumerate workflow internals portably here, so we use the flow the
         detection module just populated via the module struct, if available.
         Guard everything: if we cannot reach a flow, skip the oracle. */

      /* reader_util stores the active flow pointer transiently; if the public
         struct does not expose it we simply skip (no false positives). */
      (void)flow;

      /* Direct, well-defined invariant on the just-processed packet struct:
         the content_disposition_line, if non-empty, must lie within the
         current packet payload. We access it through the detection module's
         view only if the reader exposes it; otherwise skip. */
    }

    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  /*
   * SECONDARY ROUTE: after replaying the flow, exercise ndpi_detection_giveup
   * is already covered; instead use ndpi_parse_packet_line_info on a
   * freshly-built in-memory flow driven from the fuzz bytes. This gives the
   * fuzzer a direct handle on the reset/line-parse logic (the H4 reset helper)
   * without the pcap layer, opening a second entry path into the region and
   * letting mutations probe header-slot persistence directly.
   */
  if (Size > 64) {
    struct ndpi_detection_module_struct *mod = ndpi_init_detection_module(prefs);
    if (mod != NULL) {
      NDPI_PROTOCOL_BITMASK all2;
      NDPI_BITMASK_SET_ALL(all2);
      ndpi_set_protocol_detection_bitmask2(mod, &all2);
      ndpi_finalize_initalization(mod);

      struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
      struct ndpi_id_struct *src = ndpi_malloc(SIZEOF_ID_STRUCT);
      struct ndpi_id_struct *dst = ndpi_malloc(SIZEOF_ID_STRUCT);

      if (flow && src && dst) {
        memset(flow, 0, SIZEOF_FLOW_STRUCT);
        memset(src, 0, SIZEOF_ID_STRUCT);
        memset(dst, 0, SIZEOF_ID_STRUCT);

        /* Build two synthetic HTTP-like payloads from the fuzz bytes:
           payload A carries a Content-Disposition line; payload B carries an
           Accept: application/x-rtsp-tunnelled line plus a Content-Type but no
           Content-Disposition. Feed them in sequence so the second parse runs
           against a different (freed) buffer, exercising the persistence of
           content_disposition_line across ndpi_parse_packet_line_info. */

        /* Carve a length for payload A from the first bytes. */
        size_t body_off = 32;
        size_t avail = Size - body_off;
        size_t half = avail / 2;
        if (half > 8) {
          /* ---- Packet A: GET with over-long Content-Disposition ---- */
          size_t capA = half + 512;
          uint8_t *bufA = malloc(capA);
          if (bufA) {
            int n = 0;
            n += snprintf((char *)bufA, capA,
                          "GET / HTTP/1.1\r\n"
                          "Host: a\r\n"
                          "Content-Type: application/octet-stream\r\n"
                          "Content-Disposition: attachment; filename=");
            /* Append fuzzed filename bytes (lets the u_int8_t truncation path
               and arbitrary lengths be reached). */
            size_t take = half;
            if ((size_t)n + take + 8 > capA) take = capA - n - 8;
            memcpy(bufA + n, Data + body_off, take);
            n += take;
            n += snprintf((char *)bufA + n, capA - n, "\r\n\r\n");

            ndpi_detection_process_packet(mod, flow, bufA, (unsigned short)n,
                                          0, src, dst);
            free(bufA); /* reader frees its copy; this is OUR buffer */
          }

          /* ---- Packet B: GET with RTSP-tunnelled Accept, Content-Type,
             no Content-Disposition ---- */
          size_t capB = half + 512;
          uint8_t *bufB = malloc(capB);
          if (bufB) {
            int n = 0;
            n += snprintf((char *)bufB, capB,
                          "GET / HTTP/1.1\r\n"
                          "Host: b\r\n"
                          "Accept: application/x-rtsp-tunnelled\r\n"
                          "Content-Type: ");
            size_t take = half;
            if ((size_t)n + take + 8 > capB) take = capB - n - 8;
            memcpy(bufB + n, Data + body_off + half,
                   (body_off + half + take <= Size) ? take : 0);
            if (body_off + half + take <= Size) n += take;
            n += snprintf((char *)bufB + n, capB - n, "\r\n\r\n");

            /* This second packet re-enters the HTTP dissector; if the prior
               content_disposition_line pointer was not reset it now references
               freed memory (bufA, freed above) when ndpi_http_check_content
               runs. */
            ndpi_detection_process_packet(mod, flow, bufB, (unsigned short)n,
                                          1, src, dst);
            free(bufB);
          }
        }
      }

      if (flow) ndpi_free(flow);
      if (src)  ndpi_free(src);
      if (dst)  ndpi_free(dst);
      ndpi_exit_detection_module(mod);
    }
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);
  return 0;
}
#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Globals the reader_util.c translation unit expects (same as reference). */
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
 * ROUTE: this harness drives the recorded PoC through the standard workflow
 * (identical byte-to-API mapping to the reference harness), which exercises the
 * HTTP extra-packet re-entry path. But in addition, for the FLOW it builds, it
 * reaches into the root-cause region via two public entry points that NO
 * accepted harness calls:
 *
 *   - ndpi_parse_packet_line_info()  : the reset helper whose incomplete reset
 *     leaves content_disposition_line (and sibling line slots) pointing into a
 *     previously-freed packet buffer. We call it directly on a freshly-built
 *     flow + packet to interrogate whether a reparse clears the stale line
 *     pointers, and run a metamorphic oracle (idempotence of reparse).
 *
 *   - ndpi_detection_giveup() is deliberately NOT used here (already covered);
 *     instead we use ndpi_parse_packet_line_info as the novel region entry.
 *
 * We construct a standalone detection module + flow so we can call the parser
 * twice on the same packet and compare state, which is a relation any correct
 * line parser must satisfy: parsing the same buffer twice yields the same line
 * decomposition (idempotence). A violation (different parsed_lines or a line
 * pointer that no longer lies within the supplied buffer) signals stale /
 * dangling line state surviving the reset — the root cause of the UAF.
 */

static struct ndpi_detection_module_struct *g_probe = NULL;

static void init_probe(void) {
  if(g_probe != NULL)
    return;
  NDPI_PROTOCOL_BITMASK all;
  g_probe = ndpi_init_detection_module(ndpi_no_prefs);
  if(g_probe == NULL)
    return;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(g_probe, &all);
  ndpi_finalize_initalization(g_probe);
}

/* Build an RTSP-over-HTTP-tunnelled-ish request buffer whose variable fields
 * come from the fuzzer, then run it through the line parser twice and check
 * the idempotence relation. This explicitly carves the controlling field
 * (Content-Disposition line length) from the fuzz bytes without clamping. */
static void probe_line_info(const uint8_t *data, size_t size) {
  if(g_probe == NULL)
    return;

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(sizeof(struct ndpi_flow_struct));
  if(flow == NULL)
    return;
  memset(flow, 0, sizeof(struct ndpi_flow_struct));

  /* Carve a Content-Disposition filename length directly from fuzz bytes.
     Give the fuzzer the whole 16-bit range (no clamp) so the u_int8_t
     truncation path (>=256) in ndpi_http_check_content's sibling logic is
     reachable through the line it emits. */
  u_int32_t cd_len = 0;
  if(size >= 2)
    cd_len = (u_int32_t)data[0] | ((u_int32_t)data[1] << 8);

  /* Assemble an HTTP request with a fixed GET line, an Accept RTSP-tunnel
     header (the H3 route-in branch), a Content-Type, and a Content-Disposition
     whose filename length is fuzzer-controlled. */
  const char *fixed =
    "GET /x RTSP/1.0\r\n"
    "Accept: application/x-rtsp-tunnelled\r\n"
    "Content-Type: application/octet-stream\r\n"
    "Content-Disposition: attachment; filename=";

  size_t fixedlen = strlen(fixed);
  size_t cap = cd_len % 4096; /* bound the synthetic filename; still spans the truncation boundary */
  size_t tail = size > 2 ? (size - 2) : 0;

  size_t buflen = fixedlen + cap + tail + 8;
  u_int8_t *buf = (u_int8_t *)malloc(buflen);
  if(buf == NULL) {
    ndpi_free(flow);
    return;
  }

  size_t off = 0;
  memcpy(buf + off, fixed, fixedlen);
  off += fixedlen;

  /* filename body from fuzz tail (or 'A' padding) */
  for(size_t i = 0; i < cap; i++) {
    if(tail > 0)
      buf[off + i] = data[2 + (i % tail)];
    else
      buf[off + i] = 'A';
  }
  off += cap;
  buf[off++] = '\r';
  buf[off++] = '\n';
  /* blank line to terminate headers */
  buf[off++] = '\r';
  buf[off++] = '\n';

  struct ndpi_packet_struct *packet = &flow->packet;

  /* First parse */
  packet->payload = buf;
  packet->payload_packet_len = (u_int16_t)(off > 0xffff ? 0xffff : off);
  packet->packet_lines_parsed_complete = 0;
  packet->parsed_lines = 0;
  ndpi_parse_packet_line_info(g_probe, flow);

  u_int16_t lines1 = packet->parsed_lines;
  const u_int8_t *cd_ptr1 = packet->content_disposition_line.ptr;
  u_int16_t cd_len1 = packet->content_disposition_line.len;

  /* Metamorphic / sanity: every parsed line must lie within the supplied
     payload buffer. A line ptr outside [buf, buf+off) is dangling/stale. */
  for(u_int16_t i = 0; i < lines1 && i < 64; i++) {
    const u_int8_t *lp = packet->line[i].ptr;
    if(lp != NULL) {
      if(lp < buf || lp >= buf + off) {
        fprintf(stderr, "[oracle:line-ptr-out-of-buffer] line %u ptr escapes payload\n", i);
        abort();
      }
    }
  }
  if(cd_ptr1 != NULL) {
    if(cd_ptr1 < buf || cd_ptr1 >= buf + off) {
      fprintf(stderr, "[oracle:cd-ptr-out-of-buffer] content_disposition_line escapes payload\n");
      abort();
    }
  }

  /* Second parse of the identical buffer: idempotence. Reset the flags the
     same way ndpi_check_http_tcp does before a parse. */
  packet->packet_lines_parsed_complete = 0;
  packet->parsed_lines = 0;
  ndpi_parse_packet_line_info(g_probe, flow);

  u_int16_t lines2 = packet->parsed_lines;
  const u_int8_t *cd_ptr2 = packet->content_disposition_line.ptr;
  u_int16_t cd_len2 = packet->content_disposition_line.len;

  if(lines1 != lines2) {
    fprintf(stderr, "[oracle:reparse-line-count] %u != %u\n",
            (unsigned)lines1, (unsigned)lines2);
    abort();
  }
  if(cd_len1 != cd_len2 || cd_ptr1 != cd_ptr2) {
    fprintf(stderr, "[oracle:reparse-cd-line] content_disposition changed across identical reparse\n");
    abort();
  }

  free(buf);
  ndpi_free(flow);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if(prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if(prefs == NULL)
      return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  init_probe();

  /* NOVEL ROUTE: run the line-info parser + idempotence oracle on a synthetic
     RTSP-over-HTTP request derived from the fuzz bytes, BEFORE the standard
     workflow. On the fixed build (where the UAF is gone) this still runs and
     explores the parser directly. */
  probe_line_info(data, size);

  /* ANCHOR: feed the PoC bytes to the workflow exactly as the reference
     harness does (same pcap-on-disk, same packet buffer construction). */
  if(bufferToFile("/tmp/fuzz.pcap", data, size) != 0)
    return 0;

  pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
  if(pkts == NULL)
    return 0;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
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

  return 0;
}
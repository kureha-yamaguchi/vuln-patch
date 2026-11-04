#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* globals required by reader_util.c (same as the reference harness) */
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

  /*
   * ANCHOR: keep the reference harness byte-to-API mapping exactly -
   * write the whole (Data,Size) blob to a pcap file and open it offline,
   * so the recorded PoC is still a valid seed.
   */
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
   * EXPLORE (H2): drive the SAME flow bytes but rewrite each packet's
   * TCP payload so the first byte sequence starts with "HTTP/1." and
   * carries a "Content-Type: application/..." header. This forces
   * ndpi_check_http_tcp down the response-first branch:
   *   ndpi_parse_packet_line_info -> check_content_type_and_change_protocol
   *   -> ndpi_int_http_add_connection -> ndpi_http_check_content
   * then subsequent packets re-enter via ndpi_search_http_tcp_again
   * (extra-packet path) over stale content_line pointers.
   *
   * The response status code and the content-type subtype bytes are
   * carved from the fuzz tail and spliced in so libFuzzer owns them
   * (not clamped to a safe value).
   */
  static const char http_resp_a[] =
      "HTTP/1.1 ";
  static const char http_resp_b[] =
      " OK\r\nContent-Type: application/";
  static const char http_resp_c[] =
      "\r\nContent-Disposition: attachment; filename=";
  static const char http_resp_d[] =
      "\r\n\r\n";

  /* carve a few controlling bytes from the tail of Data */
  unsigned char code0 = (Size > 0) ? Data[Size - 1] : (unsigned char)'2';
  unsigned char code1 = (Size > 1) ? Data[Size - 2] : (unsigned char)'0';
  unsigned char code2 = (Size > 2) ? Data[Size - 3] : (unsigned char)'0';
  unsigned char sub0 = (Size > 3) ? Data[Size - 4] : (unsigned char)'x';
  unsigned char sub1 = (Size > 4) ? Data[Size - 5] : (unsigned char)'-';
  unsigned char fn0 = (Size > 5) ? Data[Size - 6] : (unsigned char)'a';
  unsigned char fn1 = (Size > 6) ? Data[Size - 7] : (unsigned char)'.';
  unsigned char fn2 = (Size > 7) ? Data[Size - 8] : (unsigned char)'e';

  int pkt_idx = 0;

  r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    /* allocate an exact-size buffer to let ASAN catch overflows */
    uint8_t *packet_checked = malloc(header->caplen);
    if (packet_checked == NULL)
      break;
    memcpy(packet_checked, pkt, header->caplen);

    /*
     * Rewrite the END of the captured packet (where the L7 payload most
     * likely sits) into an HTTP response header, when there is enough
     * room. We never grow the buffer; we only overwrite tail bytes.
     * This keeps the link/IP/TCP headers intact enough for the workflow
     * to parse the flow, while steering the dissector to the HTTP
     * response-first branch.
     */
    size_t cap = header->caplen;
    size_t need = sizeof(http_resp_a) - 1 + 3 +      /* status line head + code */
                  sizeof(http_resp_b) - 1 + 2 +      /* ct head + subtype */
                  sizeof(http_resp_c) - 1 + 3 +      /* cd head + filename */
                  sizeof(http_resp_d) - 1;           /* terminator */

    /* Only rewrite some packets so that at least one keeps the original
       bytes (preserving the PoC's own exploitable state), and later
       packets carry the HTTP-response variant to re-enter the extra
       packet machinery. */
    if (cap >= need + 54 && (pkt_idx & 1)) {
      /* place the synthetic payload at a 54-byte offset to clear a
         typical Ethernet(14)+IPv4(20)+TCP(20) header region */
      uint8_t *p = packet_checked + 54;
      size_t room = cap - 54;
      size_t off = 0;

      memcpy(p + off, http_resp_a, sizeof(http_resp_a) - 1);
      off += sizeof(http_resp_a) - 1;

      /* response status code digits (fuzzer-controlled) */
      p[off++] = code2;
      p[off++] = code1;
      p[off++] = code0;

      memcpy(p + off, http_resp_b, sizeof(http_resp_b) - 1);
      off += sizeof(http_resp_b) - 1;

      /* content-type subtype (fuzzer-controlled) */
      p[off++] = sub0;
      p[off++] = sub1;

      memcpy(p + off, http_resp_c, sizeof(http_resp_c) - 1);
      off += sizeof(http_resp_c) - 1;

      /* attachment filename bytes (fuzzer-controlled extension) */
      p[off++] = fn0;
      p[off++] = fn1;
      p[off++] = fn2;

      memcpy(p + off, http_resp_d, sizeof(http_resp_d) - 1);
      off += sizeof(http_resp_d) - 1;

      /* zero the remainder of the payload region */
      if (off < room)
        memset(p + off, 0, room - off);
    }

    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);

    pkt_idx++;
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  /*
   * NEW project functions not called by any accepted harness:
   * exercise the custom-category match and the LRU cache lookup over
   * the module we just drove, using fuzz-derived keys. These touch the
   * same region's helpers (ndpi_get_custom_category_match, and the
   * ookla_cache populated on the HTTP path) without re-entering the
   * already-covered crash path.
   */
  if (workflow->ndpi_struct != NULL) {
    if (Size >= 4) {
      char namebuf[64];
      size_t nlen = Size < sizeof(namebuf) - 1 ? Size : sizeof(namebuf) - 1;
      memcpy(namebuf, Data, nlen);
      namebuf[nlen] = '\0';
      ndpi_protocol_category_t catid = NDPI_PROTOCOL_CATEGORY_UNSPECIFIED;
      (void) ndpi_get_custom_category_match(workflow->ndpi_struct,
                                            namebuf, (u_int)nlen, &catid);
    }

    if (workflow->ndpi_struct->ookla_cache != NULL && Size >= 4) {
      u_int32_t key = (u_int32_t)Data[0] |
                      ((u_int32_t)Data[1] << 8) |
                      ((u_int32_t)Data[2] << 16) |
                      ((u_int32_t)Data[3] << 24);
      u_int16_t val = 0;
      (void) ndpi_lru_find_cache(workflow->ndpi_struct->ookla_cache,
                                 key, &val, 0);
    }
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);

  return 0;
}
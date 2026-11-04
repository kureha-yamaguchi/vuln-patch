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

/* keep the reference harness byte->file->API mapping EXACTLY */
static int bufferToFile(const char * name, const uint8_t *Data, size_t Size) {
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

  /* === ANCHOR: identical byte->API mapping as the reference harness ===
     This is what makes the recorded PoC a valid seed and drives it through
     ndpi_workflow_process_packet -> ndpi_detection_process_packet ->
     ndpi_process_extra_packet -> ndpi_search_http_tcp_again, i.e. the
     extra-packet re-entry path where ndpi_analyze_content_signature (H5)
     is invoked over possibly-stale flow->initial_binary_bytes_len state. */
  if (bufferToFile("/tmp/fuzz.pcap", Data, Size) != 0)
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

  r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    /* allocate an exact size buffer to check overflows (reference behaviour) */
    uint8_t *packet_checked = malloc(header->caplen);
    if (packet_checked == NULL)
      break;
    memcpy(packet_checked, pkt, header->caplen);

    /* main anchored call: same mapping as reference harness */
    ndpi_workflow_process_packet(workflow, header, packet_checked);

    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  /* === NEW ROUTE (H5 exploration) ===
     After all packets have been processed, re-synthesize a short HTTP
     response/extra packet from the TAIL of the fuzz input and feed it to the
     already-detected flows via the public ndpi_detection_process_packet /
     ndpi_process_extra_packet path on THIS workflow's detection module.

     The workflow keeps per-flow state (check_extra_packets /
     extra_packets_func = ndpi_search_http_tcp_again) alive across packets;
     ndpi_workflow owns the ndpi_struct. We allocate a *fresh* flow and a pair
     of id structs with the library's own allocators and drive the
     extra-packet re-entry explicitly, so that on the FIXED build the whole
     harness runs and the fuzzer can explore ndpi_analyze_content_signature
     over freshly-synthesized (and then-freed) packet buffers -- the exact
     stale-buffer lifecycle the root cause is about.

     This calls ndpi_detection_process_packet + ndpi_process_extra_packet +
     ndpi_detection_giveup on a flow we own, a route the reference harness
     never takes directly. */
  if (Size > 64) {
    struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    struct ndpi_id_struct *src = ndpi_malloc(SIZEOF_ID_STRUCT);
    struct ndpi_id_struct *dst = ndpi_malloc(SIZEOF_ID_STRUCT);

    if (flow != NULL && src != NULL && dst != NULL) {
      memset(flow, 0, SIZEOF_FLOW_STRUCT);
      memset(src, 0, SIZEOF_ID_STRUCT);
      memset(dst, 0, SIZEOF_ID_STRUCT);

      /* Build a minimal IPv4+TCP packet carrying an HTTP request, then a
         second IPv4+TCP packet carrying an HTTP response with a binary body,
         each from a SEPARATE short-lived buffer that is freed between calls.
         The library caches content/line pointers from the first buffer; the
         second extra-packet pass re-dereferences them -> H5 territory. */

      /* ---- packet 1: HTTP request (seeds http_stage / line pointers) ---- */
      {
        static const char *req =
          "GET /download/setup.exe HTTP/1.1\r\n"
          "Host: example.com\r\n"
          "Content-Type: application/octet-stream\r\n"
          "Content-Disposition: attachment; filename=\"setup.exe\"\r\n"
          "\r\n";
        size_t hlen = strlen(req);
        size_t iphlen = 20, tcphlen = 20;
        size_t plen = iphlen + tcphlen + hlen;
        uint8_t *p = malloc(plen);
        if (p != NULL) {
          memset(p, 0, plen);
          /* IPv4 header */
          p[0] = 0x45;                 /* version 4, ihl 5 */
          p[2] = (uint8_t)((plen >> 8) & 0xff);
          p[3] = (uint8_t)(plen & 0xff);
          p[8] = 64;                   /* ttl */
          p[9] = 6;                    /* protocol TCP */
          p[12] = 10; p[13] = 0; p[14] = 0; p[15] = 1;   /* src ip */
          p[16] = 10; p[17] = 0; p[18] = 0; p[19] = 2;   /* dst ip */
          /* TCP header */
          p[iphlen + 0] = 0xc0; p[iphlen + 1] = 0x00;    /* src port */
          p[iphlen + 2] = 0x00; p[iphlen + 3] = 0x50;    /* dst port 80 */
          p[iphlen + 12] = 0x50;        /* data offset 5 */
          p[iphlen + 13] = 0x18;        /* PSH|ACK */
          memcpy(p + iphlen + tcphlen, req, hlen);

          ndpi_detection_process_packet(workflow->ndpi_struct, flow,
                                        p, (unsigned short)plen,
                                        1000, src, dst);
          free(p);  /* buffer gone; any cached ptr into it is now stale */
        }
      }

      /* ---- packet 2..N: HTTP responses with fuzzer-owned binary body,
             driven through the extra-packet path (http_detected flow). ---- */
      {
        /* carve a body chunk from the tail of the fuzz input */
        size_t off = Size / 2;
        size_t body_avail = Size - off;
        if (body_avail > 512) body_avail = 512;

        /* status line + headers choose a content-type from fuzz bytes */
        char hdr[256];
        int hl = snprintf(hdr, sizeof(hdr),
            "HTTP/1.1 200 OK\r\n"
            "Server: fuzz\r\n"
            "Content-Type: %s\r\n"
            "Content-Disposition: attachment; filename=\"%c%c%c%c.exe\"\r\n"
            "\r\n",
            (Data[0] & 1) ? "application/x-msdownload"
                          : "video/mpeg",
            (char)('a' + (Data[1] % 26)),
            (char)('a' + (Data[2] % 26)),
            (char)('a' + (Data[3] % 26)),
            (char)('a' + (Data[4] % 26)));
        if (hl < 0) hl = 0;
        if (hl > (int)sizeof(hdr)) hl = (int)sizeof(hdr);

        size_t iphlen = 20, tcphlen = 20;
        size_t plen = iphlen + tcphlen + (size_t)hl + body_avail;
        if (plen > 65535) plen = 65535;
        uint8_t *p = malloc(plen);
        if (p != NULL) {
          size_t payload_room = plen - iphlen - tcphlen;
          size_t used = 0;
          memset(p, 0, plen);
          p[0] = 0x45;
          p[2] = (uint8_t)((plen >> 8) & 0xff);
          p[3] = (uint8_t)(plen & 0xff);
          p[8] = 64;
          p[9] = 6;
          p[12] = 10; p[13] = 0; p[14] = 0; p[15] = 2;
          p[16] = 10; p[17] = 0; p[18] = 0; p[19] = 1;
          p[iphlen + 0] = 0x00; p[iphlen + 1] = 0x50;   /* src port 80 */
          p[iphlen + 2] = 0xc0; p[iphlen + 3] = 0x00;   /* dst port */
          p[iphlen + 12] = 0x50;
          p[iphlen + 13] = 0x18;

          if ((size_t)hl <= payload_room) {
            memcpy(p + iphlen + tcphlen, hdr, (size_t)hl);
            used = (size_t)hl;
            /* binary signature body bytes owned by the fuzzer (e.g. MZ/PK) */
            size_t can = payload_room - used;
            if (can > body_avail) can = body_avail;
            if (can > 0)
              memcpy(p + iphlen + tcphlen + used, Data + off, can);
          }

          /* Drive the extra-packet re-entry explicitly a few times so
             ndpi_search_http_tcp_again -> ndpi_analyze_content_signature
             runs over this then-freed buffer. */
          ndpi_detection_process_packet(workflow->ndpi_struct, flow,
                                        p, (unsigned short)plen,
                                        2000, dst, src);

          ndpi_process_extra_packet(workflow->ndpi_struct, flow,
                                    p, (unsigned short)plen,
                                    3000, dst, src);

          free(p);
        }

        /* final give-up: another not-yet-exercised entry that re-touches
           flow protocol/category state after the extra-packet passes. */
        {
          u_int8_t guessed = 0;
          ndpi_detection_giveup(workflow->ndpi_struct, flow, 1, &guessed);
        }
      }
    }

    if (flow) ndpi_flow_free(flow);
    if (src)  ndpi_free(src);
    if (dst)  ndpi_free(dst);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);

  return 0;
}
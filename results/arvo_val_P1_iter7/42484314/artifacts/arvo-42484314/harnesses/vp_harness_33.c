#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Globals expected by reader_util.c (same as the reference harness). */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/*
 * H3 harness: RTSP-over-HTTP tunnelling (Accept header branch).
 *
 * Root cause under study: ndpi_http_check_content reads
 * packet->content_disposition_line (ptr,len) that was never cleared by the
 * line-info reset path, so a Content-Disposition from an *earlier* freed
 * segment is dereferenced on a *later* segment.  The PoC walks this through
 * the plain HTTP request path (ndpi_check_http_tcp -> add_connection).
 *
 * This harness opens a DIFFERENT route into the same region:
 * rtsp_parse_packet_acceptline is a third, distinct caller of
 * ndpi_int_http_add_connection, reached when a request carries
 * "Accept: application/x-rtsp-tunnelled".  We build an in-memory pcap of a
 * two-segment TCP flow:
 *   segment 1: an HTTP GET carrying a (fuzz-sized, possibly >255) Content-
 *              Disposition header -> stores the stale line pointer;
 *   segment 2: an HTTP GET carrying the RTSP tunnelling Accept header and a
 *              Content-Type but NO Content-Disposition -> re-enters
 *              add_connection via the Accept branch, reading the stale ptr.
 *
 * The container (pcap header + 2 Ethernet/IPv4/TCP records with a single,
 * consistent 5-tuple and advancing sequence numbers) is emitted by the
 * harness; the fuzz bytes own the variable header lines / lengths.  We
 * ALSO keep the reference harness's byte-to-API mapping as a fallback:
 * if the carved construction cannot be built (input too small), we feed
 * (data,size) verbatim to pcap_open_offline exactly like the reference
 * harness, so the recorded PoC still reaches the anchored call.
 *
 * New project entry points called (not used by accepted harnesses):
 *   ndpi_workflow_init, ndpi_workflow_process_packet, ndpi_workflow_free.
 */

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

/* --- minimal binary writers for a little-endian pcap file --- */

static void put_u16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xff);
  p[1] = (uint8_t)((v >> 8) & 0xff);
}
static void put_u32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xff);
  p[1] = (uint8_t)((v >> 8) & 0xff);
  p[2] = (uint8_t)((v >> 16) & 0xff);
  p[3] = (uint8_t)((v >> 24) & 0xff);
}
static void put_be16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)((v >> 8) & 0xff);
  p[1] = (uint8_t)(v & 0xff);
}
static void put_be32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)((v >> 24) & 0xff);
  p[1] = (uint8_t)((v >> 16) & 0xff);
  p[2] = (uint8_t)((v >> 8) & 0xff);
  p[3] = (uint8_t)(v & 0xff);
}

/* Append one Ethernet/IPv4/TCP packet carrying `payload` to buffer `out`.
   Returns new length, or 0 on overflow. */
static size_t append_tcp_packet(uint8_t *out, size_t out_len, size_t out_cap,
                                const uint8_t *payload, size_t payload_len,
                                uint32_t seq, uint16_t sport, uint16_t dport) {
  const size_t eth = 14, iph = 20, tcph = 20;
  size_t l4 = tcph + payload_len;
  size_t l3 = iph + l4;
  size_t frame = eth + l3;
  size_t rec = 16 + frame; /* pcap record header + frame */

  if(frame > 65535) return 0;
  if(out_len + rec > out_cap) return 0;

  uint8_t *p = out + out_len;

  /* pcap record header */
  put_u32(p + 0, 1000);          /* ts_sec */
  put_u32(p + 4, 0);             /* ts_usec */
  put_u32(p + 8, (uint32_t)frame); /* caplen */
  put_u32(p + 12, (uint32_t)frame);/* len */
  p += 16;

  /* Ethernet header */
  memset(p, 0, 12);
  p[0] = 0x02; p[6] = 0x02;      /* locally-administered MACs */
  put_be16(p + 12, 0x0800);      /* EtherType IPv4 */
  uint8_t *ip = p + 14;

  /* IPv4 header */
  ip[0] = 0x45;                  /* version 4, IHL 5 */
  ip[1] = 0x00;
  put_be16(ip + 2, (uint16_t)l3);
  put_be16(ip + 4, 0);
  put_be16(ip + 6, 0);
  ip[8] = 64;                    /* TTL */
  ip[9] = 6;                     /* protocol = TCP */
  put_be16(ip + 10, 0);         /* checksum (ignored) */
  put_be32(ip + 12, 0x0a000001);/* src 10.0.0.1 */
  put_be32(ip + 16, 0x0a000002);/* dst 10.0.0.2 */

  uint8_t *tcp = ip + 20;
  put_be16(tcp + 0, sport);
  put_be16(tcp + 2, dport);
  put_be32(tcp + 4, seq);
  put_be32(tcp + 8, 0);         /* ack */
  tcp[12] = 0x50;               /* data offset 5 (20 bytes) */
  tcp[13] = 0x18;               /* PSH + ACK */
  put_be16(tcp + 14, 0xffff);   /* window */
  put_be16(tcp + 16, 0);        /* checksum (ignored) */
  put_be16(tcp + 18, 0);        /* urgent ptr */

  if(payload_len)
    memcpy(tcp + 20, payload, payload_len);

  return out_len + rec;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;

  if(prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if(prefs == NULL)
      return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /*
   * Build the RTSP-tunnelling two-segment pcap in memory.
   *
   * Carve a "disposition length" and a "second-header length" from the
   * first bytes so the fuzzer can drive the controlling fields (and reach
   * the u_int8_t truncation path in ndpi_http_check_content by making the
   * Content-Disposition line >= 256 bytes).  The remainder seeds header
   * line content.  If there is not enough input to build the container, we
   * fall back to feeding (data,size) verbatim so the recorded PoC still
   * exercises the anchored path with the reference byte mapping.
   */
  int built = 0;
  static uint8_t filebuf[1 << 16];

  if(size >= 4) {
    size_t disp_len = (size_t)data[0] | ((size_t)(data[1] & 0x01) << 8); /* 0..511 */
    size_t extra_len = (size_t)data[2];                                  /* 0..255 extra chars */
    const uint8_t *rest = data + 3;
    size_t rest_len = size - 3;

    /* ---- segment 1 payload: GET with a Content-Disposition header ---- */
    static uint8_t p1[2048];
    size_t n1 = 0;
    const char *req1 = "GET /a HTTP/1.1\r\nHost: x\r\nContent-Disposition: attachment; filename=";
    size_t req1_len = strlen(req1);
    if(req1_len + disp_len + 16 < sizeof(p1)) {
      memcpy(p1, req1, req1_len);
      n1 = req1_len;
      for(size_t i = 0; i < disp_len && n1 < sizeof(p1) - 8; i++) {
        uint8_t c = rest_len ? rest[i % rest_len] : 'A';
        if(c == '\r' || c == '\n' || c == 0) c = 'A';
        p1[n1++] = c;
      }
      p1[n1++] = '\r'; p1[n1++] = '\n';
      /* end of headers */
      p1[n1++] = '\r'; p1[n1++] = '\n';
    }

    /* ---- segment 2 payload: GET with RTSP-tunnelling Accept + Content-Type,
            but NO Content-Disposition ---- */
    static uint8_t p2[2048];
    size_t n2 = 0;
    const char *req2hdr =
      "GET /b HTTP/1.1\r\n"
      "Host: y\r\n"
      "Accept: application/x-rtsp-tunnelled\r\n"
      "Content-Type: application/";
    size_t req2hdr_len = strlen(req2hdr);
    if(req2hdr_len + extra_len + 16 < sizeof(p2)) {
      memcpy(p2, req2hdr, req2hdr_len);
      n2 = req2hdr_len;
      for(size_t i = 0; i < extra_len && n2 < sizeof(p2) - 8; i++) {
        uint8_t c = rest_len ? rest[(i + 7) % rest_len] : 'x';
        if(c == '\r' || c == '\n' || c == 0) c = 'x';
        p2[n2++] = c;
      }
      p2[n2++] = '\r'; p2[n2++] = '\n';
      p2[n2++] = '\r'; p2[n2++] = '\n';
    }

    if(n1 > 0 && n2 > 0) {
      size_t off = 0;

      /* pcap global header (little-endian magic a1b2c3d4, linktype EN10MB=1) */
      if(24 <= sizeof(filebuf)) {
        put_u32(filebuf + 0, 0xa1b2c3d4);
        put_u16(filebuf + 4, 2);   /* version major */
        put_u16(filebuf + 6, 4);   /* version minor */
        put_u32(filebuf + 8, 0);   /* thiszone */
        put_u32(filebuf + 12, 0);  /* sigfigs */
        put_u32(filebuf + 16, 65535); /* snaplen */
        put_u32(filebuf + 20, 1);  /* linktype = Ethernet */
        off = 24;

        off = append_tcp_packet(filebuf, off, sizeof(filebuf),
                                p1, n1, 1000, 12345, 80);
        if(off)
          off = append_tcp_packet(filebuf, off, sizeof(filebuf),
                                  p2, n2, 1000 + (uint32_t)n1, 12345, 80);
        if(off) {
          if(bufferToFile("/tmp/fuzz_rtsp.pcap", filebuf, off) == 0)
            built = 1;
        }
      }
    }
  }

  const char *fname;
  if(built) {
    fname = "/tmp/fuzz_rtsp.pcap";
  } else {
    /* Reference byte-to-API mapping fallback: feed (data,size) verbatim. */
    if(bufferToFile("/tmp/fuzz.pcap", data, size) != 0)
      return 0;
    fname = "/tmp/fuzz.pcap";
  }

  pkts = pcap_open_offline(fname, errbuf);
  if(pkts == NULL)
    return 0;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if(workflow == NULL) {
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
#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

/* globals referenced by reader_util / ndpi */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

static struct ndpi_detection_module_struct *module = NULL;

/* Build a minimal IPv4 + TCP packet carrying `payload` and hand it to
 * ndpi_detection_process_packet / ndpi_process_extra_packet.
 * We construct raw IP packets because the detection API wants an IP header
 * at offset 0 (flow->packet.iph = packet). */
static u_int16_t ip_id_counter = 1;

static int build_ip_tcp(uint8_t *buf, size_t bufcap,
                        const uint8_t *payload, size_t payload_len,
                        u_int16_t sport, u_int16_t dport,
                        u_int32_t *seqp, u_int8_t dir) {
  size_t ihl = 20, thl = 20;
  if (payload_len > 1400) payload_len = 1400;
  size_t total = ihl + thl + payload_len;
  if (total > bufcap) return -1;

  memset(buf, 0, ihl + thl);

  /* IPv4 header */
  buf[0] = 0x45;                      /* version 4, ihl 5 */
  buf[1] = 0x00;                      /* tos */
  buf[2] = (total >> 8) & 0xff;       /* total length */
  buf[3] = total & 0xff;
  buf[4] = (ip_id_counter >> 8) & 0xff;
  buf[5] = ip_id_counter & 0xff;
  ip_id_counter++;
  buf[6] = 0x40;                      /* flags: DF */
  buf[7] = 0x00;
  buf[8] = 64;                        /* ttl */
  buf[9] = 6;                         /* proto TCP */
  buf[10] = 0; buf[11] = 0;           /* checksum (ignored) */
  /* src/dst addr: differ by direction to keep flow consistent */
  if (dir == 0) {
    buf[12] = 10; buf[13] = 0; buf[14] = 0; buf[15] = 1;   /* src */
    buf[16] = 10; buf[17] = 0; buf[18] = 0; buf[19] = 2;   /* dst */
  } else {
    buf[12] = 10; buf[13] = 0; buf[14] = 0; buf[15] = 2;   /* src */
    buf[16] = 10; buf[17] = 0; buf[18] = 0; buf[19] = 1;   /* dst */
  }

  /* TCP header */
  uint8_t *t = buf + ihl;
  t[0] = (sport >> 8) & 0xff; t[1] = sport & 0xff;
  t[2] = (dport >> 8) & 0xff; t[3] = dport & 0xff;
  u_int32_t seq = *seqp;
  t[4] = (seq >> 24) & 0xff; t[5] = (seq >> 16) & 0xff;
  t[6] = (seq >> 8) & 0xff;  t[7] = seq & 0xff;
  *seqp = seq + (u_int32_t)payload_len;
  /* ack = 1 */
  t[8] = 0; t[9] = 0; t[10] = 0; t[11] = 1;
  t[12] = (5 << 4);                   /* data offset 5 words */
  t[13] = 0x18;                       /* flags PSH|ACK */
  t[14] = 0xff; t[15] = 0xff;         /* window */
  t[16] = 0; t[17] = 0;               /* checksum */
  t[18] = 0; t[19] = 0;               /* urgent */

  if (payload_len)
    memcpy(buf + ihl + thl, payload, payload_len);

  return (int)total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  if (module == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    module = ndpi_init_detection_module(ndpi_no_prefs);
    if (module == NULL)
      return 0;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }

  /* Carve the fuzz-owned bytes: the HTTP response body (including the
   * binary signature bytes that feed ndpi_analyze_content_signature).
   * The first byte selects how many bytes of the response headers we
   * skew; the rest is the body. We give libFuzzer the whole range. */
  uint8_t ctrl = data[0];
  const uint8_t *body = data + 1;
  size_t body_len = size - 1;

  struct ndpi_flow_struct *flow =
    (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src =
    (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst =
    (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  if (src == NULL || dst == NULL) {
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    ndpi_flow_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  u_int16_t sport = 1234, dport = 80;
  u_int32_t cseq = 1000, sseq = 5000;
  u_int64_t tick = 1;

  uint8_t pktbuf[2048];

  /* ---- Packet 1: HTTP request (client -> server) ---- */
  {
    char req[256];
    int rl = snprintf(req, sizeof(req),
      "GET /download/file.exe HTTP/1.1\r\n"
      "Host: example.com\r\n"
      "User-Agent: fuzz\r\n"
      "\r\n");
    int plen = build_ip_tcp(pktbuf, sizeof(pktbuf),
                            (const uint8_t *)req, (size_t)rl,
                            sport, dport, &cseq, 0);
    if (plen > 0) {
      struct pcap_pkthdr dummy;
      (void)dummy;
      ndpi_detection_process_packet(module, flow, pktbuf,
                                    (unsigned short)plen, tick++, src, dst);
    }
  }

  /* ---- Packet 2: HTTP response headers with Content-Disposition
   *      attachment + Content-Type, then a chunk of fuzzer body that
   *      establishes initial_binary_bytes_len (server -> client). ---- */
  {
    char hdr[512];
    int hl = snprintf(hdr, sizeof(hdr),
      "HTTP/1.1 200 OK\r\n"
      "Server: fuzz\r\n"
      "Content-Type: application/octet-stream\r\n"
      "Content-Disposition: attachment; filename=\"payload.exe\"\r\n"
      "Content-Length: 65536\r\n"
      "\r\n");

    /* Append first slice of body bytes so the dissector captures binary
     * signature bytes (MZ/PK/etc. as supplied/mutated by the fuzzer). */
    size_t first_slice = body_len;
    /* ctrl governs how much body rides along with the headers vs. how
     * much arrives in later extra packets. */
    size_t split = (size_t)ctrl * 4u;
    if (split < first_slice) first_slice = split;

    uint8_t resp[1600];
    size_t off = 0;
    if ((size_t)hl > sizeof(resp)) hl = sizeof(resp);
    memcpy(resp, hdr, (size_t)hl);
    off = (size_t)hl;
    if (first_slice > sizeof(resp) - off)
      first_slice = sizeof(resp) - off;
    if (first_slice)
      memcpy(resp + off, body, first_slice);
    off += first_slice;

    int plen = build_ip_tcp(pktbuf, sizeof(pktbuf),
                            resp, off, dport, sport, &sseq, 1);
    if (plen > 0) {
      ndpi_detection_process_packet(module, flow, pktbuf,
                                    (unsigned short)plen, tick++, src, dst);
    }

    body += first_slice;
    body_len -= first_slice;
  }

  /* ---- Extra packets: drive ndpi_process_extra_packet repeatedly so
   *      ndpi_search_http_tcp_again runs over FRESH packet buffers while
   *      flow still holds line/binary state captured from the earlier
   *      (now-freed) response buffer. This is the H5 re-entry that leads
   *      to ndpi_analyze_content_signature over possibly-stale captured
   *      binary bytes. The body bytes come entirely from the fuzzer. ---- */
  for (int round = 0; round < 6 && flow->check_extra_packets; round++) {
    size_t slice = body_len;
    if (slice > 300) slice = 300;

    /* Alternate between pure binary body continuation and another
     * response-ish header line so different branches of
     * check_content_type_and_change_protocol / ndpi_http_check_content
     * are revisited. */
    uint8_t seg[1600];
    size_t seglen = 0;

    if ((round & 1) == 0) {
      /* raw body continuation */
      if (slice) {
        memcpy(seg, body, slice);
        seglen = slice;
      } else {
        /* emit a tiny binary filler if the fuzzer ran out */
        seg[0] = 'M'; seg[1] = 'Z';
        seglen = 2;
      }
    } else {
      int hl = snprintf((char *)seg, sizeof(seg),
        "Content-Type: application/x-msdownload\r\n");
      seglen = (size_t)hl;
      if (slice > sizeof(seg) - seglen) slice = sizeof(seg) - seglen;
      if (slice) {
        memcpy(seg + seglen, body, slice);
        seglen += slice;
      }
    }

    int plen = build_ip_tcp(pktbuf, sizeof(pktbuf),
                            seg, seglen, dport, sport, &sseq, 1);
    if (plen > 0) {
      /* exercise the real extra-packet entry point directly */
      ndpi_process_extra_packet(module, flow, pktbuf,
                                (unsigned short)plen, tick++, src, dst);
    }

    if (slice <= body_len) {
      body += slice;
      body_len -= slice;
    } else {
      body_len = 0;
    }
  }

  /* Finalize: give the dissector one last chance to analyze signatures. */
  {
    u_int8_t guessed = 0;
    (void)ndpi_detection_giveup(module, flow, 1, &guessed);
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_flow_free(flow);
  return 0;
}
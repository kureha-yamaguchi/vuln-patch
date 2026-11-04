#include "reader_util.h"
#include "ndpi_api.h"
#include <pcap/pcap.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <arpa/inet.h>

/* Globals the project's reader_util expects (mirrors reference harness). */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

static struct ndpi_detection_module_struct *module = NULL;

/* Minimal IPv4 + TCP header builder. Returns total length written. */
static unsigned short build_tcp_packet(uint8_t *out, size_t out_cap,
                                       const uint8_t *payload, size_t payload_len,
                                       uint16_t sport, uint16_t dport,
                                       uint32_t seq) {
  const size_t ip_hlen = 20;
  const size_t tcp_hlen = 20;
  size_t total = ip_hlen + tcp_hlen + payload_len;
  if (total > out_cap) {
    payload_len = out_cap - ip_hlen - tcp_hlen;
    total = ip_hlen + tcp_hlen + payload_len;
  }
  memset(out, 0, ip_hlen + tcp_hlen);

  /* IPv4 header */
  out[0] = 0x45;                 /* version 4, IHL 5 */
  out[1] = 0x00;                 /* TOS */
  out[2] = (uint8_t)(total >> 8);/* total length */
  out[3] = (uint8_t)(total & 0xff);
  out[4] = 0x00; out[5] = 0x01;  /* id */
  out[6] = 0x40; out[7] = 0x00;  /* flags: DF */
  out[8] = 0x40;                 /* TTL */
  out[9] = 0x06;                 /* protocol: TCP */
  /* checksum (10,11) left 0 — nDPI does not verify */
  /* src ip 10.0.0.1 */
  out[12] = 10; out[13] = 0; out[14] = 0; out[15] = 1;
  /* dst ip 10.0.0.2 */
  out[16] = 10; out[17] = 0; out[18] = 0; out[19] = 2;

  /* TCP header */
  uint8_t *tcp = out + ip_hlen;
  tcp[0] = (uint8_t)(sport >> 8); tcp[1] = (uint8_t)(sport & 0xff);
  tcp[2] = (uint8_t)(dport >> 8); tcp[3] = (uint8_t)(dport & 0xff);
  tcp[4] = (uint8_t)(seq >> 24); tcp[5] = (uint8_t)(seq >> 16);
  tcp[6] = (uint8_t)(seq >> 8);  tcp[7] = (uint8_t)(seq & 0xff);
  /* ack 0 */
  tcp[12] = 0x50;                /* data offset 5 */
  tcp[13] = 0x18;                /* PSH|ACK */
  tcp[14] = 0xff; tcp[15] = 0xff;/* window */

  if (payload_len > 0)
    memcpy(out + ip_hlen + tcp_hlen, payload, payload_len);

  return (unsigned short)total;
}

/* A first HTTP request that typically sets detected proto + check_extra_packets.
   Includes Content-Type and Content-Disposition so the stale-line-pointer
   lifecycle is seeded. */
static const char *first_http_req =
  "GET /file.exe HTTP/1.1\r\n"
  "Host: example.com\r\n"
  "User-Agent: fuzz\r\n"
  "Content-Type: application/octet-stream\r\n"
  "Content-Disposition: attachment; filename=payload.exe\r\n"
  "\r\n";

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 4)
    return 0;

  if (module == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    module = ndpi_init_detection_module();
    if (module == NULL)
      return 0;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }

  /* Carve a couple of controlling knobs from the first bytes. */
  uint16_t sport = (uint16_t)(0x8000 | (data[0] << 8 | data[1]));
  uint16_t dport = 80;               /* http-ish */
  size_t nextra = 2 + (data[2] % 6); /* number of extra packets (2..7) */
  (void)data[3];

  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow == NULL)
    return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);

  struct ndpi_id_struct *src = ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  if (src == NULL || dst == NULL) {
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    ndpi_flow_free(flow);
    return 0;
  }
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  const size_t CAP = 2048;
  uint64_t tick = 1000;

  /* --- Packet 1: the HTTP request, in its own exact-size malloc buffer. --- */
  {
    size_t plen = strlen(first_http_req);
    size_t cap = 40 + plen;
    uint8_t *pktbuf = (uint8_t *)malloc(cap);
    if (pktbuf) {
      unsigned short tot = build_tcp_packet(pktbuf, cap,
                                            (const uint8_t *)first_http_req, plen,
                                            sport, dport, 1);
      /* exact-size copy to catch overflows and make earlier buffers
         genuinely freed before re-entry */
      uint8_t *exact = (uint8_t *)malloc(tot);
      if (exact) {
        memcpy(exact, pktbuf, tot);
        ndpi_detection_process_packet(module, flow, exact, tot, tick, src, dst);
        free(exact);
      }
      free(pktbuf);
    }
    tick += 10;
  }

  /* --- Extra packets: fuzzer owns the payloads. Each is a FRESH malloc'd
     exact-size buffer freed right after the call, so any line pointer the
     library cached from an earlier packet now dangles on re-entry
     through ndpi_process_extra_packet -> extra_packets_func. --- */
  {
    /* Use the remainder of the input, split across nextra packets, so the
       fuzzer can shape the HTTP response / content-type bytes on re-entry. */
    size_t off = 4;
    size_t remaining = (size > off) ? (size - off) : 0;
    size_t per = (nextra > 0 && remaining > 0) ? (remaining / nextra) : 0;
    if (per == 0) per = 1;

    for (size_t i = 0; i < nextra; i++) {
      size_t take = per;
      if (off + take > size) take = (off < size) ? (size - off) : 0;

      /* Build payload: optionally prefix with "HTTP/1." to hit the response
         branch (check_content_type_and_change_protocol) for some packets,
         driven by a carved byte. */
      uint8_t hdrsel = (uint8_t)(i < size ? data[(off + i) % size] : 0);
      const char *hdr = NULL;
      size_t hlen = 0;
      if ((hdrsel & 3) == 0) {
        hdr = "HTTP/1.1 200 OK\r\nContent-Type: video/mpeg\r\n"
              "Content-Disposition: attachment; filename=a.mkv\r\n\r\n";
        hlen = strlen(hdr);
      } else if ((hdrsel & 3) == 1) {
        hdr = "GET /x.exe HTTP/1.1\r\nHost: h\r\n"
              "Content-Type: application/x-msdownload\r\n\r\n";
        hlen = strlen(hdr);
      }

      size_t payload_len = hlen + take;
      uint8_t *payload = (uint8_t *)malloc(payload_len ? payload_len : 1);
      if (!payload) break;
      if (hlen) memcpy(payload, hdr, hlen);
      if (take) memcpy(payload + hlen, data + off, take);

      size_t cap = 40 + payload_len;
      if (cap > CAP) cap = CAP;
      uint8_t *pktbuf = (uint8_t *)malloc(cap);
      if (pktbuf) {
        unsigned short tot = build_tcp_packet(pktbuf, cap,
                                              payload, payload_len,
                                              sport, dport,
                                              (uint32_t)(2 + i));
        uint8_t *exact = (uint8_t *)malloc(tot);
        if (exact) {
          memcpy(exact, pktbuf, tot);
          /* Re-entry: with check_extra_packets set by packet 1, this drives
             ndpi_process_extra_packet -> ndpi_search_http_tcp_again over a
             buffer that differs from the one the earlier line pointers came
             from. */
          ndpi_detection_process_packet(module, flow, exact, tot, tick, src, dst);
          free(exact);
        }
        free(pktbuf);
      }
      free(payload);

      off += take;
      tick += 10;
      if (off >= size) off = (size > 4) ? 4 : 0;
    }
  }

  /* Metamorphic oracle: ndpi_detection_giveup should be idempotent for the
     app_protocol it reports — calling it twice must not change the committed
     app protocol. Only compare when the second call does not re-guess. */
  {
    u_int8_t guessed1 = 0, guessed2 = 0;
    ndpi_protocol r1 = ndpi_detection_giveup(module, flow, 1, &guessed1);
    ndpi_protocol r2 = ndpi_detection_giveup(module, flow, 1, &guessed2);
    if (r1.app_protocol != r2.app_protocol ||
        r1.master_protocol != r2.master_protocol) {
      fprintf(stderr,
              "[oracle:giveup_idempotence] app %u!=%u or master %u!=%u\n",
              (unsigned)r1.app_protocol, (unsigned)r2.app_protocol,
              (unsigned)r1.master_protocol, (unsigned)r2.master_protocol);
      abort();
    }
  }

  ndpi_free(src);
  ndpi_free(dst);
  ndpi_flow_free(flow);
  return 0;
}
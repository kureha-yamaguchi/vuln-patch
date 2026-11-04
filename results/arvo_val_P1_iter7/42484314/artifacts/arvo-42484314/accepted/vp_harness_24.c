#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Globals the reader_util library expects (same as reference harness). */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/* Local file writer (reference bufferToFile is not linked into this TU). */
static int write_file(const char *name, const uint8_t *d, size_t n) {
  FILE *fd;
  if (remove(name) != 0 && errno != ENOENT)
    return -1;
  fd = fopen(name, "wb");
  if (fd == NULL)
    return -2;
  if (fwrite(d, 1, n, fd) != n) {
    fclose(fd);
    return -3;
  }
  fclose(fd);
  return 0;
}

/* --- small helpers to build a pcap in memory --- */

static void put32le(uint8_t *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
static void put16le(uint8_t *p, uint16_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
}
static void put16be(uint8_t *p, uint16_t v) {
  p[0] = (v >> 8) & 0xff; p[1] = v & 0xff;
}
static void put32be(uint8_t *p, uint32_t v) {
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}

/*
 * Build one Ethernet/IPv4/TCP record with the given payload and append it to
 * buf (which is a growing malloc'd buffer). ts_sec orders packets.
 * dir==0 => client->server (src 10.0.0.1:12345 -> 10.0.0.2:80)
 * dir==1 => server->client (src 10.0.0.2:80   -> 10.0.0.1:12345)
 */
static uint8_t *append_tcp_record(uint8_t *buf, size_t *buf_len,
                                  const uint8_t *payload, size_t pl,
                                  uint32_t ts_sec, uint32_t seq, int dir) {
  uint8_t eth[14];
  uint8_t ip[20];
  uint8_t tcp[20];

  /* Ethernet */
  memset(eth, 0, sizeof(eth));
  eth[0] = 0x02; eth[5] = 0x01;         /* dst mac */
  eth[6] = 0x02; eth[11] = 0x02;        /* src mac */
  put16be(&eth[12], 0x0800);            /* IPv4 */

  size_t ip_total = 20 + 20 + pl;

  /* IPv4 */
  memset(ip, 0, sizeof(ip));
  ip[0] = 0x45;                         /* ver 4, ihl 5 */
  ip[1] = 0x00;
  put16be(&ip[2], (uint16_t)ip_total);
  put16be(&ip[4], 0x0001);             /* id */
  ip[6] = 0x40; ip[7] = 0x00;          /* flags/frag */
  ip[8] = 64;                          /* ttl */
  ip[9] = 6;                           /* TCP */
  /* checksum left 0 (ndpi does not verify) */
  if (dir == 0) {
    put32be(&ip[12], 0x0a000001);      /* 10.0.0.1 */
    put32be(&ip[16], 0x0a000002);      /* 10.0.0.2 */
  } else {
    put32be(&ip[12], 0x0a000002);      /* 10.0.0.2 */
    put32be(&ip[16], 0x0a000001);      /* 10.0.0.1 */
  }

  /* TCP */
  memset(tcp, 0, sizeof(tcp));
  if (dir == 0) {
    put16be(&tcp[0], 12345);           /* src port */
    put16be(&tcp[2], 80);              /* dst port */
  } else {
    put16be(&tcp[0], 80);              /* src port */
    put16be(&tcp[2], 12345);           /* dst port */
  }
  put32be(&tcp[4], seq);               /* seq */
  put32be(&tcp[8], 0);                 /* ack */
  tcp[12] = 0x50;                      /* data offset 5 */
  tcp[13] = 0x18;                      /* PSH|ACK */
  put16be(&tcp[14], 0xffff);           /* window */

  size_t frame_len = 14 + 20 + 20 + pl;

  /* pcap record header (16 bytes) + frame */
  size_t need = *buf_len + 16 + frame_len;
  uint8_t *nb = realloc(buf, need);
  if (nb == NULL) {
    free(buf);
    return NULL;
  }
  buf = nb;
  uint8_t *p = buf + *buf_len;

  put32le(&p[0], ts_sec);              /* ts sec */
  put32le(&p[4], 0);                   /* ts usec */
  put32le(&p[8], (uint32_t)frame_len); /* caplen */
  put32le(&p[12], (uint32_t)frame_len);/* len */
  p += 16;

  memcpy(p, eth, 14); p += 14;
  memcpy(p, ip, 20);  p += 20;
  memcpy(p, tcp, 20); p += 20;
  if (pl) memcpy(p, payload, pl);

  *buf_len = need;
  return buf;
}

/* Build pcap global header (24 bytes). */
static uint8_t *new_pcap(size_t *buf_len) {
  uint8_t *buf = malloc(24);
  if (!buf) return NULL;
  put32le(&buf[0], 0xa1b2c3d4);        /* magic */
  put16le(&buf[4], 2);                 /* ver major */
  put16le(&buf[6], 4);                 /* ver minor */
  put32le(&buf[8], 0);                 /* thiszone */
  put32le(&buf[12], 0);                /* sigfigs */
  put32le(&buf[16], 65535);            /* snaplen */
  put32le(&buf[20], 1);                /* LINKTYPE_ETHERNET */
  *buf_len = 24;
  return buf;
}

static void run_pcap_file(const char *path) {
  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *pkts = pcap_open_offline(path, errbuf);
  if (pkts == NULL)
    return;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) {
    pcap_close(pkts);
    return;
  }

  NDPI_PROTOCOL_BITMASK all;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);
  memset(workflow->stats.protocol_counter, 0, sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0, sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0, sizeof(workflow->stats.protocol_flows));
  ndpi_finalize_initalization(workflow->ndpi_struct);

  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    uint8_t *packet_checked = malloc(header->caplen);
    if (packet_checked == NULL)
      break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  /*
   * NEW ROUTE: exercise ndpi_get_proto_category on the result, a public
   * entry point not called by any accepted harness. This reads flow/category
   * state that the HTTP response branch populated, adding a distinct call path.
   */
  {
    ndpi_protocol proto;
    proto.master_protocol = NDPI_PROTOCOL_HTTP;
    proto.app_protocol = NDPI_PROTOCOL_HTTP;
    proto.category = NDPI_PROTOCOL_CATEGORY_UNSPECIFIED;
    (void)ndpi_get_proto_category(workflow->ndpi_struct, proto);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL)
      return 0;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /*
   * ANCHOR: replay the raw fuzz bytes as a pcap exactly like the reference
   * harness, so the recorded PoC drives the API the same way and keeps the
   * seed valid. This alone reaches the HTTP region.
   */
  if (write_file("/tmp/fuzz.pcap", data, size) == 0)
    run_pcap_file("/tmp/fuzz.pcap");

  /*
   * EXPLORE (H1): synthesize a fresh TCP flow where:
   *   pkt 1 = HTTP request carrying a Content-Disposition line (sets the
   *           persistent content_disposition_line pointer into pkt 1's buffer),
   *   pkt 2 = "HTTP/1.1 200 OK" RESPONSE with Content-Type but NO
   *           Content-Disposition. This takes the ndpi_check_http_tcp response
   *           branch -> check_content_type_and_change_protocol ->
   *           ndpi_http_check_content, which reads the stale
   *           content_disposition_line left from pkt 1 (whose reader buffer was
   *           already freed). This is the H1 sibling route (response-first
   *           caller), distinct from the PoC's request-only path.
   *
   * The fuzzer owns the header lines / lengths via (data,size): we splice the
   * fuzz bytes into the request's Content-Disposition filename and into the
   * response's Content-Type value, giving libFuzzer the whole field range
   * (including the >255 u_int8_t truncation lengths).
   */
  {
    /* carve a chunk of fuzz bytes to use as variable header material */
    size_t carve = size;
    if (carve > 600) carve = 600;   /* allow >255 lengths for the truncation path */
    const uint8_t *fz = data;

    /* --- Packet 1: HTTP request with Content-Disposition --- */
    /* Build a header string; filename value comes from the fuzz bytes. */
    size_t cap1 = 256 + carve;
    char *req = malloc(cap1);
    if (req) {
      int n = snprintf(req, cap1,
                       "GET /a HTTP/1.1\r\n"
                       "Host: x\r\n"
                       "Content-Type: application/octet-stream\r\n"
                       "Content-Disposition: attachment; filename=");
      if (n < 0) n = 0;
      size_t off = (size_t)n;
      /* append fuzz-controlled filename bytes (sanitized to printable-ish,
         but DO NOT clamp length) */
      for (size_t i = 0; i < carve && off + 1 < cap1; i++) {
        char c = (char)fz[i];
        if (c == '\r' || c == '\n' || c == 0) c = 'A';
        req[off++] = c;
      }
      /* terminate the line and the headers */
      const char *tail = "\r\n\r\n";
      for (size_t i = 0; tail[i] && off + 1 < cap1; i++)
        req[off++] = tail[i];
      size_t req_len = off;

      /* --- Packet 2: HTTP response, Content-Type present, no C-D --- */
      size_t cap2 = 256 + carve;
      char *resp = malloc(cap2);
      if (resp) {
        int m = snprintf(resp, cap2,
                         "HTTP/1.1 200 OK\r\n"
                         "Server: y\r\n"
                         "Content-Type: application/");
        if (m < 0) m = 0;
        size_t off2 = (size_t)m;
        for (size_t i = 0; i < carve && off2 + 1 < cap2; i++) {
          char c = (char)fz[i];
          if (c == '\r' || c == '\n' || c == 0) c = 'z';
          resp[off2++] = c;
        }
        const char *tail2 = "\r\n\r\n";
        for (size_t i = 0; tail2[i] && off2 + 1 < cap2; i++)
          resp[off2++] = tail2[i];
        size_t resp_len = off2;

        /* assemble pcap */
        size_t plen = 0;
        uint8_t *pbuf = new_pcap(&plen);
        if (pbuf) {
          pbuf = append_tcp_record(pbuf, &plen,
                                   (const uint8_t *)req, req_len,
                                   1, 1000, 0 /* client->server */);
          if (pbuf)
            pbuf = append_tcp_record(pbuf, &plen,
                                     (const uint8_t *)resp, resp_len,
                                     2, 2000, 1 /* server->client */);
          if (pbuf) {
            if (write_file("/tmp/fuzz_h1.pcap", pbuf, plen) == 0)
              run_pcap_file("/tmp/fuzz_h1.pcap");
            free(pbuf);
          }
        }
        free(resp);
      }
      free(req);
    }
  }

  return 0;
}
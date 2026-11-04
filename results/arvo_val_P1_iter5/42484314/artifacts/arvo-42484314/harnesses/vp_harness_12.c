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

/* ---- pcap-file emitter (little-endian, Ethernet linktype) ------------- */

static void put32(uint8_t **p, uint32_t v) {
  (*p)[0] = v & 0xff; (*p)[1] = (v >> 8) & 0xff;
  (*p)[2] = (v >> 16) & 0xff; (*p)[3] = (v >> 24) & 0xff;
  *p += 4;
}
static void put16(uint8_t **p, uint16_t v) {
  (*p)[0] = v & 0xff; (*p)[1] = (v >> 8) & 0xff;
  *p += 2;
}
static void put16be(uint8_t **p, uint16_t v) {
  (*p)[0] = (v >> 8) & 0xff; (*p)[1] = v & 0xff;
  *p += 2;
}

/* write a pcap global header */
static void emit_pcap_hdr(uint8_t **p) {
  put32(p, 0xa1b2c3d4); /* magic */
  put16(p, 2); put16(p, 4); /* version 2.4 */
  put32(p, 0); put32(p, 0); /* tz, sigfigs */
  put32(p, 65535); /* snaplen */
  put32(p, 1); /* LINKTYPE_ETHERNET */
}

/*
 * Emit one Ethernet/IPv4/TCP frame carrying `payload`.
 * seq/ack control direction via swapped ports.
 * dir==0: client->server (src port 50000, dst 80)
 * dir==1: server->client (src port 80, dst 50000)
 */
static void emit_tcp_frame(uint8_t **p, uint32_t ts_sec,
                           const uint8_t *payload, uint16_t plen,
                           int dir, uint32_t seq, uint32_t ack) {
  uint8_t frame[2048];
  uint8_t *f = frame;
  uint16_t ip_total = 20 + 20 + plen;

  /* Ethernet header (14 bytes) */
  for (int i = 0; i < 6; i++) *f++ = 0x11;      /* dst mac */
  for (int i = 0; i < 6; i++) *f++ = 0x22;      /* src mac */
  put16be(&f, 0x0800);                          /* ethertype IPv4 */

  /* IPv4 header (20 bytes) */
  *f++ = 0x45;                                  /* ver/ihl */
  *f++ = 0x00;                                  /* tos */
  put16be(&f, ip_total);                        /* total length */
  put16be(&f, 0x0001);                          /* id */
  put16be(&f, 0x4000);                          /* flags/frag */
  *f++ = 64;                                    /* ttl */
  *f++ = 6;                                     /* proto TCP */
  put16be(&f, 0);                               /* checksum (ignored) */
  if (dir == 0) {
    *f++ = 10; *f++ = 0; *f++ = 0; *f++ = 1;    /* src */
    *f++ = 10; *f++ = 0; *f++ = 0; *f++ = 2;    /* dst */
  } else {
    *f++ = 10; *f++ = 0; *f++ = 0; *f++ = 2;
    *f++ = 10; *f++ = 0; *f++ = 0; *f++ = 1;
  }

  /* TCP header (20 bytes) */
  if (dir == 0) { put16be(&f, 50000); put16be(&f, 80); }
  else          { put16be(&f, 80);    put16be(&f, 50000); }
  put32(&f, seq); /* note: not byte-order-correct but consistent per side */
  put32(&f, ack);
  *f++ = 0x50;                                  /* data offset = 5 */
  *f++ = 0x18;                                  /* PSH|ACK */
  put16be(&f, 65535);                           /* window */
  put16be(&f, 0);                               /* checksum */
  put16be(&f, 0);                               /* urg ptr */

  if (plen) { memcpy(f, payload, plen); f += plen; }

  uint32_t caplen = (uint32_t)(f - frame);
  /* pcap record header */
  put32(p, ts_sec);
  put32(p, 0);
  put32(p, caplen);
  put32(p, caplen);
  memcpy(*p, frame, caplen);
  *p += caplen;
}

static void run_pcap_bytes(const uint8_t *buf, size_t len) {
  char errbuf[PCAP_ERRBUF_SIZE];
  FILE *fd;
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  NDPI_PROTOCOL_BITMASK all;

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) return;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /* write to temp file (pcap needs a file/fd) */
  if (remove("/tmp/fuzz_h5.pcap") != 0 && errno != ENOENT) return;
  fd = fopen("/tmp/fuzz_h5.pcap", "wb");
  if (fd == NULL) return;
  if (fwrite(buf, 1, len, fd) != len) { fclose(fd); return; }
  fclose(fd);

  pkts = pcap_open_offline("/tmp/fuzz_h5.pcap", errbuf);
  if (pkts == NULL) return;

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
  while (r > 0) {
    uint8_t *packet_checked = malloc(header->caplen);
    if (!packet_checked) break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /*
   * If the input already looks like a pcap (the recorded PoC), pass it
   * through verbatim exactly as the reference harness does, so the PoC
   * byte->API mapping is preserved and the known crash still reproduces.
   */
  if (size >= 4 &&
      data[0] == 0xd4 && data[1] == 0xc3 && data[2] == 0xb2 && data[3] == 0xa1) {
    run_pcap_bytes(data, size);
    return 0;
  }
  if (size >= 4 &&
      data[0] == 0xa1 && data[1] == 0xb2 && data[2] == 0xc3 && data[3] == 0xd4) {
    run_pcap_bytes(data, size);
    return 0;
  }

  /*
   * Otherwise BUILD the H5 variant container ourselves:
   *   pkt1: HTTP request (GET) with a Content-Disposition header that is
   *         long enough to set content_disposition_line in packet 1.
   *   pkt2: HTTP response (HTTP/1.x) with a fuzz-controlled Content-Type
   *         line and NO Content-Disposition; this drives the
   *         content_line / ndpi_strncasestr mime-check branch of
   *         ndpi_http_check_content (the 'application/x...' table lookup),
   *         while content_disposition_line may remain stale from pkt1.
   *   pkt3+: extra packet(s) on the same flow so the extra-packet path
   *         (ndpi_search_http_tcp_again) re-enters the dissector.
   *
   * The fuzzer OWNS the Content-Type value bytes: we seed with
   * "application/x" so the switch(app[0]) selects the 'x' mime table, then
   * splice the fuzz remainder in so app_len_avail and the trailing bytes
   * read by ndpi_strncasestr vary across the whole range.
   */
  if (size < 1) return 0;

  /* a small header to let the fuzzer tweak the Content-Type tail length */
  uint8_t ctype_sel = data[0];
  const uint8_t *tail = data + 1;
  size_t tail_len = size - 1;
  if (tail_len > 200) tail_len = 200;

  /* carve the mime discriminator byte: let fuzzer pick 'e'/'v'/'x'/other */
  char disc = 'x';
  switch (ctype_sel & 0x3) {
    case 0: disc = 'e'; break;
    case 1: disc = 'v'; break;
    case 2: disc = 'x'; break;
    case 3: disc = 'm'; break; /* pushes toward "mpeg" strncasestr branch */
  }

  /* ---- packet 1 payload: HTTP request with Content-Disposition ------- */
  char req[512];
  int rq = snprintf(req, sizeof(req),
      "GET /f HTTP/1.1\r\n"
      "Host: a.b\r\n"
      "Content-Disposition: attachment; filename=\"stalefile.exe\"\r\n"
      "\r\n");
  if (rq <= 0) return 0;

  /* ---- packet 2 payload: HTTP response, fuzzed Content-Type, no CD ---- */
  char resp[512];
  int rp = snprintf(resp, sizeof(resp),
      "HTTP/1.1 200 OK\r\n"
      "Server: x\r\n"
      "Content-Type: application/%c", disc);
  if (rp <= 0 || rp >= (int)sizeof(resp) - 8) return 0;

  /* splice fuzz bytes directly into the Content-Type value (printable-ish) */
  size_t rpu = (size_t)rp;
  for (size_t i = 0; i < tail_len && rpu < sizeof(resp) - 6; i++) {
    uint8_t c = tail[i];
    if (c == '\r' || c == '\n' || c == 0) c = '_';
    resp[rpu++] = (char)c;
  }
  /* terminate the Content-Type line and end headers (no Content-Disposition) */
  if (rpu < sizeof(resp) - 4) resp[rpu++] = '\r';
  if (rpu < sizeof(resp) - 3) resp[rpu++] = '\n';
  if (rpu < sizeof(resp) - 2) resp[rpu++] = '\r';
  if (rpu < sizeof(resp) - 1) resp[rpu++] = '\n';
  resp[rpu] = '\0';

  /* ---- packet 3 payload: another response fragment on same flow ------ */
  char resp2[128];
  int rp2 = snprintf(resp2, sizeof(resp2),
      "HTTP/1.1 200 OK\r\n"
      "Content-Type: application/%c\r\n"
      "\r\n", disc);
  if (rp2 <= 0) return 0;

  /* ---- assemble the pcap in memory ----------------------------------- */
  uint8_t out[8192];
  uint8_t *p = out;

  emit_pcap_hdr(&p);
  /* client -> server: the request (stage 0) */
  emit_tcp_frame(&p, 1, (const uint8_t *)req, (uint16_t)rq, 0, 1000, 0);
  /* server -> client: the response (sets content_line, no CD) */
  emit_tcp_frame(&p, 2, (const uint8_t *)resp, (uint16_t)rpu, 1, 5000, 1000 + rq);
  /* server -> client again: extra packet -> extra_packets_func path */
  emit_tcp_frame(&p, 3, (const uint8_t *)resp2, (uint16_t)rp2, 1, 5000 + rpu, 1000 + rq);
  /* one more extra packet with minimal payload to keep flow alive */
  {
    const char *x = "X";
    emit_tcp_frame(&p, 4, (const uint8_t *)x, 1, 1, 5000 + rpu + rp2, 1000 + rq);
  }

  size_t out_len = (size_t)(p - out);
  run_pcap_bytes(out, out_len);

  return 0;
}
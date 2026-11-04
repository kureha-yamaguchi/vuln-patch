#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>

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
    if (errno != ENOENT) return -1;
  }
  fd = fopen(name, "wb");
  if (fd == NULL) return -2;
  if (fwrite(Data, 1, Size, fd) != Size) { fclose(fd); return -3; }
  fclose(fd);
  return 0;
}

/* ---- minimal pcap/ethernet/ip/tcp builders (little-endian pcap) ---- */

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t *p, uint32_t v) {
  p[0]=(uint8_t)(v>>24);p[1]=(uint8_t)(v>>16);p[2]=(uint8_t)(v>>8);p[3]=(uint8_t)v;
}

/* IP checksum */
static uint16_t ipcsum(const uint8_t *buf, int len) {
  uint32_t sum = 0;
  for (int i = 0; i + 1 < len; i += 2) sum += (buf[i] << 8) | buf[i+1];
  if (len & 1) sum += buf[len-1] << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return (uint16_t)(~sum);
}

/* append one ethernet/IPv4/TCP packet carrying `payload` to a growing byte buffer
   in pcap record format. seq is TCP sequence number, dir: 0 = client->server */
static size_t append_packet(uint8_t *out, size_t off,
                            const uint8_t *payload, size_t plen,
                            uint32_t seq, int dir) {
  uint8_t pkt[2048];
  size_t p = 0;

  /* Ethernet */
  uint8_t dstmac[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
  uint8_t srcmac[6] = {0x66,0x77,0x88,0x99,0xaa,0xbb};
  if (dir) { memcpy(pkt+p, srcmac, 6); memcpy(pkt+p+6, dstmac, 6); }
  else     { memcpy(pkt+p, dstmac, 6); memcpy(pkt+p+6, srcmac, 6); }
  p += 12;
  put16(pkt+p, 0x0800); p += 2; /* IPv4 */

  size_t ip_off = p;
  size_t ip_hlen = 20;
  size_t tcp_hlen = 20;
  size_t total_ip = ip_hlen + tcp_hlen + plen;

  /* IPv4 header */
  pkt[p+0] = 0x45;              /* ver/ihl */
  pkt[p+1] = 0x00;             /* tos */
  put16(pkt+p+2, (uint16_t)total_ip);
  put16(pkt+p+4, 0x0001);     /* id */
  put16(pkt+p+6, 0x4000);     /* flags/frag (DF) */
  pkt[p+8] = 64;              /* ttl */
  pkt[p+9] = 6;              /* proto TCP */
  put16(pkt+p+10, 0);        /* csum placeholder */
  if (dir) { put32(pkt+p+12, 0x0a000002); put32(pkt+p+16, 0x0a000001); }
  else     { put32(pkt+p+12, 0x0a000001); put32(pkt+p+16, 0x0a000002); }
  uint16_t ic = ipcsum(pkt+ip_off, ip_hlen);
  put16(pkt+p+10, ic);
  p += ip_hlen;

  /* TCP header */
  uint16_t sport = dir ? 80 : 49152;
  uint16_t dport = dir ? 49152 : 80;
  put16(pkt+p+0, sport);
  put16(pkt+p+2, dport);
  put32(pkt+p+4, seq);
  put32(pkt+p+8, 1);          /* ack */
  pkt[p+12] = (uint8_t)((tcp_hlen/4) << 4);
  pkt[p+13] = 0x18;          /* PSH+ACK */
  put16(pkt+p+14, 0xffff);   /* window */
  put16(pkt+p+16, 0);        /* csum (not validated by ndpi) */
  put16(pkt+p+18, 0);        /* urg */
  p += tcp_hlen;

  /* payload */
  if (plen) { memcpy(pkt+p, payload, plen); p += plen; }

  /* pcap record header (little-endian global header below => LE record) */
  uint8_t rec[16];
  uint32_t caplen = (uint32_t)p;
  /* ts_sec */ rec[0]=0;rec[1]=0;rec[2]=0;rec[3]=0;
  /* ts_usec */ rec[4]=(uint8_t)seq;rec[5]=0;rec[6]=0;rec[7]=0;
  rec[8]=(uint8_t)(caplen);rec[9]=(uint8_t)(caplen>>8);rec[10]=(uint8_t)(caplen>>16);rec[11]=(uint8_t)(caplen>>24);
  rec[12]=rec[8];rec[13]=rec[9];rec[14]=rec[10];rec[15]=rec[11];

  memcpy(out+off, rec, 16); off += 16;
  memcpy(out+off, pkt, p); off += p;
  return off;
}

static void run_pcap_file(const char *path) {
  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *pkts = pcap_open_offline(path, errbuf);
  if (pkts == NULL) return;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) { pcap_close(pkts); return; }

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
    uint8_t *packet_checked = (uint8_t *)malloc(header->caplen);
    if (packet_checked) {
      memcpy(packet_checked, pkt, header->caplen);
      ndpi_workflow_process_packet(workflow, header, packet_checked);
      free(packet_checked);
    }
    r = pcap_next_ex(pkts, &header, &pkt);
  }
  ndpi_workflow_free(workflow);
  pcap_close(pkts);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /* ------------------------------------------------------------------ *
   * Route-in (H3): build an RTSP-over-HTTP tunnelled TCP flow in-harness.
   *
   * Packet 1 = HTTP request carrying Content-Disposition (sets stale
   *            packet->content_disposition_line pointing into pkt1 buffer).
   * Packet 2 = HTTP request with "Accept: application/x-rtsp-tunnelled"
   *            and a non-empty Content-Type, but NO Content-Disposition.
   *            This reaches rtsp_parse_packet_acceptline ->
   *            ndpi_int_http_add_connection -> ndpi_http_check_content,
   *            which reads the now-stale content_disposition_line.
   *
   * Controlling fields carved from the fuzz bytes (given full range):
   *   - the Content-Disposition line length / content (pkt1), including
   *     the >255 u_int8_t-truncation territory,
   *   - the Content-Type value bytes (pkt2 content_line.len gate).
   * ------------------------------------------------------------------ */
  {
    /* carve a length for the Content-Disposition filename from byte 0,
       and reuse remaining bytes as raw filename content (full range). */
    size_t cd_extra = 0;
    const uint8_t *cd_src = NULL;
    size_t cd_src_len = 0;
    uint8_t ct_byte = 'v';

    if (size >= 1) {
      cd_extra = data[0];           /* 0..255 -> pushes into u_int8_t wrap */
      cd_src = data + 1;
      cd_src_len = (size > 1) ? size - 1 : 0;
      if (size >= 2) ct_byte = data[1];
    }
    /* allow even larger disposition via second byte to cross 256 boundary */
    if (size >= 2) cd_extra += ((size_t)data[1]) ;

    /* Build packet 1 payload: GET request with Content-Disposition. */
    char p1[2000];
    int n1 = 0;
    n1 += snprintf(p1 + n1, sizeof(p1) - n1,
                   "GET /a HTTP/1.1\r\nHost: x.com\r\n"
                   "Content-Disposition: attachment; filename=");
    /* append carved filename bytes (printable-ish, bounded) */
    size_t cap = sizeof(p1) - n1 - 16;
    size_t want = cd_extra;
    if (want > cap) want = cap;
    for (size_t i = 0; i < want; i++) {
      uint8_t c = 'A';
      if (cd_src && cd_src_len) c = cd_src[i % cd_src_len];
      if (c == '\r' || c == '\n' || c == 0) c = '.';
      p1[n1++] = (char)c;
    }
    n1 += snprintf(p1 + n1, sizeof(p1) - n1, "\r\n\r\n");

    /* Build packet 2 payload: GET with RTSP tunnelled Accept + Content-Type,
       NO Content-Disposition. */
    char p2[512];
    int n2 = 0;
    char ctc = (char)ct_byte;
    if (ctc == '\r' || ctc == '\n' || ctc == 0) ctc = 'v';
    n2 += snprintf(p2 + n2, sizeof(p2) - n2,
                   "GET /b HTTP/1.1\r\nHost: x.com\r\n"
                   "Accept: application/x-rtsp-tunnelled\r\n"
                   "Content-Type: %cideo/mpeg\r\n\r\n", ctc);

    /* pcap global header (little-endian), DLT_EN10MB (1) */
    static const uint8_t ghdr[24] = {
      0xd4,0xc3,0xb2,0xa1, /* magic LE */
      0x02,0x00,0x04,0x00, /* version 2.4 */
      0x00,0x00,0x00,0x00, /* thiszone */
      0x00,0x00,0x00,0x00, /* sigfigs */
      0xff,0xff,0x00,0x00, /* snaplen 65535 */
      0x01,0x00,0x00,0x00  /* DLT_EN10MB */
    };

    uint8_t *buf = (uint8_t *)malloc(24 + 2 * (16 + 14 + 20 + 20 + 2100));
    if (buf) {
      size_t off = 0;
      memcpy(buf, ghdr, 24); off = 24;
      off = append_packet(buf, off, (const uint8_t *)p1, (size_t)n1, 1000, 0);
      off = append_packet(buf, off, (const uint8_t *)p2,
                          (size_t)n2, 1000 + (uint32_t)n1, 0);

      if (bufferToFile("/tmp/fuzz_rtsp.pcap", buf, off) == 0) {
        run_pcap_file("/tmp/fuzz_rtsp.pcap");
      }
      free(buf);
    }
  }

  /* ------------------------------------------------------------------ *
   * Preserve the reference harness's exact byte-to-API mapping so the
   * recorded PoC still reaches the same API the same way (and so a
   * raw-pcap seed is still valid for this target).
   * ------------------------------------------------------------------ */
  if (bufferToFile("/tmp/fuzz.pcap", data, size) == 0) {
    run_pcap_file("/tmp/fuzz.pcap");
  }

  return 0;
}
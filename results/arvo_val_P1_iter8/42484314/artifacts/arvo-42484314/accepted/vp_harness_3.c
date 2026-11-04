#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* globals required by reader_util.c (same as reference harness) */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/*
 * H3: reach ndpi_int_http_add_connection on a plain HTTP request (GET) flow,
 * so that it sets extra_packets_func = ndpi_search_http_tcp_again, caches
 * content_line / content_disposition_line pointers into the current packet
 * buffer, then re-enters on subsequent packets -- re-running
 * ndpi_http_check_content over possibly stale line pointers.
 *
 * Route taken: we build a synthetic PCAP (classic little-endian pcap) in
 * memory with several TCP packets on the same 5-tuple:
 *   pkt1: GET request with Content-Type / Content-Disposition headers
 *   pkt2..N: further payload on the same flow driving the extra-packet
 *            re-entry (ndpi_process_extra_packet -> ndpi_search_http_tcp_again)
 *
 * The fuzzer owns the request-line and header bytes (spliced into pkt1 and
 * the later packets), while we emit the fixed PCAP/Ethernet/IP/TCP scaffold
 * that makes the library take the TCP-HTTP branch.
 *
 * We DRIVE THE SAME FUZZED BYTES through a fresh workflow (a public entry
 * route distinct from the raw ndpi_detection_process_packet harnesses) by
 * pushing every packet through ndpi_workflow_process_packet.
 */

/* ---- small buffer writer ---- */
struct buf {
  uint8_t *p;
  size_t len;
  size_t cap;
};

static void buf_init(struct buf *b) {
  b->cap = 4096;
  b->len = 0;
  b->p = (uint8_t *)malloc(b->cap);
}
static void buf_free(struct buf *b) { free(b->p); b->p = NULL; }
static void buf_ensure(struct buf *b, size_t extra) {
  if (b->len + extra > b->cap) {
    while (b->len + extra > b->cap) b->cap *= 2;
    b->p = (uint8_t *)realloc(b->p, b->cap);
  }
}
static void buf_put(struct buf *b, const void *data, size_t n) {
  buf_ensure(b, n);
  memcpy(b->p + b->len, data, n);
  b->len += n;
}
static void put_u16_le(struct buf *b, uint16_t v) {
  uint8_t t[2] = { (uint8_t)(v & 0xff), (uint8_t)(v >> 8) };
  buf_put(b, t, 2);
}
static void put_u32_le(struct buf *b, uint32_t v) {
  uint8_t t[4] = { (uint8_t)(v & 0xff), (uint8_t)((v >> 8) & 0xff),
                   (uint8_t)((v >> 16) & 0xff), (uint8_t)((v >> 24) & 0xff) };
  buf_put(b, t, 4);
}
static void put_u16_be(struct buf *b, uint16_t v) {
  uint8_t t[2] = { (uint8_t)(v >> 8), (uint8_t)(v & 0xff) };
  buf_put(b, t, 2);
}
static void put_u32_be(struct buf *b, uint32_t v) {
  uint8_t t[4] = { (uint8_t)(v >> 24), (uint8_t)((v >> 16) & 0xff),
                   (uint8_t)((v >> 8) & 0xff), (uint8_t)(v & 0xff) };
  buf_put(b, t, 4);
}

/* checksum helper (IP header) */
static uint16_t ip_checksum(const uint8_t *data, size_t len) {
  uint32_t sum = 0;
  size_t i;
  for (i = 0; i + 1 < len; i += 2)
    sum += (uint32_t)((data[i] << 8) | data[i + 1]);
  if (i < len)
    sum += (uint32_t)(data[i] << 8);
  while (sum >> 16)
    sum = (sum & 0xffff) + (sum >> 16);
  return (uint16_t)(~sum);
}

/* Append one Ethernet/IPv4/TCP packet carrying `payload` (seq ordering handled
 * by caller) into the pcap record stream `out`. */
static void append_packet(struct buf *out,
                          uint32_t seq,
                          const uint8_t *payload, uint16_t payload_len) {
  struct buf frame;
  buf_init(&frame);

  /* Ethernet header (14 bytes) */
  uint8_t eth_dst[6] = { 0x00, 0x11, 0x22, 0x33, 0x44, 0x55 };
  uint8_t eth_src[6] = { 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb };
  buf_put(&frame, eth_dst, 6);
  buf_put(&frame, eth_src, 6);
  put_u16_be(&frame, 0x0800); /* IPv4 */

  /* IPv4 header (20 bytes) */
  uint16_t ip_total = (uint16_t)(20 + 20 + payload_len);
  size_t ip_off = frame.len;
  uint8_t ipbuf[20];
  memset(ipbuf, 0, sizeof(ipbuf));
  ipbuf[0] = 0x45;                  /* v4, ihl 5 */
  ipbuf[1] = 0x00;                  /* tos */
  ipbuf[2] = (uint8_t)(ip_total >> 8);
  ipbuf[3] = (uint8_t)(ip_total & 0xff);
  ipbuf[4] = 0x00; ipbuf[5] = 0x01; /* id */
  ipbuf[6] = 0x40; ipbuf[7] = 0x00; /* flags: DF */
  ipbuf[8] = 0x40;                  /* ttl */
  ipbuf[9] = 0x06;                  /* proto TCP */
  ipbuf[10] = 0; ipbuf[11] = 0;     /* checksum placeholder */
  ipbuf[12] = 10; ipbuf[13] = 0; ipbuf[14] = 0; ipbuf[15] = 1; /* src */
  ipbuf[16] = 10; ipbuf[17] = 0; ipbuf[18] = 0; ipbuf[19] = 2; /* dst */
  uint16_t ipc = ip_checksum(ipbuf, 20);
  ipbuf[10] = (uint8_t)(ipc >> 8);
  ipbuf[11] = (uint8_t)(ipc & 0xff);
  buf_put(&frame, ipbuf, 20);
  (void)ip_off;

  /* TCP header (20 bytes) */
  uint8_t tcpbuf[20];
  memset(tcpbuf, 0, sizeof(tcpbuf));
  /* source port 12345, dest port 80 */
  tcpbuf[0] = (uint8_t)(12345 >> 8); tcpbuf[1] = (uint8_t)(12345 & 0xff);
  tcpbuf[2] = (uint8_t)(80 >> 8);    tcpbuf[3] = (uint8_t)(80 & 0xff);
  tcpbuf[4] = (uint8_t)(seq >> 24); tcpbuf[5] = (uint8_t)(seq >> 16);
  tcpbuf[6] = (uint8_t)(seq >> 8);  tcpbuf[7] = (uint8_t)(seq & 0xff);
  /* ack num = 0 */
  tcpbuf[12] = 0x50;              /* data offset 5 (20 bytes), no options */
  tcpbuf[13] = 0x18;             /* PSH | ACK */
  tcpbuf[14] = 0xff; tcpbuf[15] = 0xff; /* window */
  /* checksum 0 -> nDPI does not verify by default */
  buf_put(&frame, tcpbuf, 20);

  if (payload_len)
    buf_put(&frame, payload, payload_len);

  /* pcap record header: ts_sec, ts_usec, incl_len, orig_len */
  put_u32_le(out, 1);                 /* ts sec */
  put_u32_le(out, 0);                 /* ts usec */
  put_u32_le(out, (uint32_t)frame.len);
  put_u32_le(out, (uint32_t)frame.len);
  buf_put(out, frame.p, frame.len);

  buf_free(&frame);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Split the fuzz bytes into two chunks: first chunk becomes extra bytes
   * appended to the request payload (header values owned by fuzzer), second
   * chunk becomes later-packet payloads for the extra-packet re-entry. */
  if (size < 4)
    return 0;

  size_t half = size / 2;

  /* --- build request payload (pkt1) --- */
  struct buf req;
  buf_init(&req);
  {
    static const char line1[] = "GET /x HTTP/1.1\r\n";
    static const char ctype[] = "Content-Type: application/octet-stream\r\n";
    static const char cdisp[] =
        "Content-Disposition: attachment; filename=\"a.exe\"\r\n";
    static const char host[]  = "Host: example.com\r\n";
    buf_put(&req, line1, sizeof(line1) - 1);
    buf_put(&req, ctype, sizeof(ctype) - 1);
    buf_put(&req, cdisp, sizeof(cdisp) - 1);
    buf_put(&req, host, sizeof(host) - 1);
    /* splice fuzzer bytes as an extra header line so the fuzzer can mutate
     * header content reaching ndpi_check_http_header / line parsing. */
    static const char xhdr[] = "X-Fuzz: ";
    buf_put(&req, xhdr, sizeof(xhdr) - 1);
    if (half > 0)
      buf_put(&req, data, half);
    static const char crlfcrlf[] = "\r\n\r\n";
    buf_put(&req, crlfcrlf, sizeof(crlfcrlf) - 1);
  }
  if (req.len > 1400) req.len = 1400;

  /* --- assemble the PCAP --- */
  struct buf pcap;
  buf_init(&pcap);

  /* global header (classic pcap, little-endian) */
  put_u32_le(&pcap, 0xa1b2c3d4);  /* magic */
  put_u16_le(&pcap, 2);           /* version major */
  put_u16_le(&pcap, 4);           /* version minor */
  put_u32_le(&pcap, 0);           /* thiszone */
  put_u32_le(&pcap, 0);           /* sigfigs */
  put_u32_le(&pcap, 65535);       /* snaplen */
  put_u32_le(&pcap, 1);           /* DLT_EN10MB (Ethernet) */

  uint32_t seq = 1000;
  append_packet(&pcap, seq, req.p, (uint16_t)req.len);
  seq += (uint32_t)req.len;

  /* subsequent packets drive the extra-packet re-entry. Chop the remaining
   * fuzz bytes into a few payloads. */
  const uint8_t *rest = data + half;
  size_t rest_len = size - half;
  {
    size_t off = 0;
    int pkts = 0;
    while (off < rest_len && pkts < 5) {
      size_t chunk = rest_len - off;
      if (chunk > 300) chunk = 300;
      append_packet(&pcap, seq, rest + off, (uint16_t)chunk);
      seq += (uint32_t)chunk;
      off += chunk;
      pkts++;
    }
    /* Ensure at least a couple of extra packets even if fuzz bytes are thin,
     * so the extra-packet re-entry path is exercised. */
    if (pkts < 2) {
      static const uint8_t pad[8] = { 0x0d, 0x0a, 0x0d, 0x0a, 0, 0, 0, 0 };
      append_packet(&pcap, seq, pad, sizeof(pad));
      seq += sizeof(pad);
      append_packet(&pcap, seq, pad, sizeof(pad));
    }
  }

  buf_free(&req);

  /* --- set up workflow (same init as reference harness) --- */
  if (prefs == NULL) {
    prefs = (struct ndpi_workflow_prefs *)calloc(
        sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) {
      buf_free(&pcap);
      return 0;
    }
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
  }

  /* write pcap to tmp (pcap_open_offline needs a path for this libpcap) */
  const char *fname = "/tmp/fuzz_h3.pcap";
  {
    FILE *fd = fopen(fname, "wb");
    if (fd == NULL) {
      buf_free(&pcap);
      return 0;
    }
    if (fwrite(pcap.p, 1, pcap.len, fd) != pcap.len) {
      fclose(fd);
      buf_free(&pcap);
      return 0;
    }
    fclose(fd);
  }
  buf_free(&pcap);

  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *pkts = pcap_open_offline(fname, errbuf);
  if (pkts == NULL)
    return 0;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) {
    pcap_close(pkts);
    return 0;
  }

  NDPI_PROTOCOL_BITMASK all;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);
  memset(workflow->stats.protocol_counter, 0,
         sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0,
         sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0,
         sizeof(workflow->stats.protocol_flows));
  ndpi_finalize_initalization(workflow->ndpi_struct);

  struct pcap_pkthdr *header;
  const u_char *pkt;
  int r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    uint8_t *packet_checked = (uint8_t *)malloc(header->caplen);
    if (packet_checked == NULL)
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
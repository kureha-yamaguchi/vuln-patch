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

static int bufferToFile(const char *name, const uint8_t *Data, size_t Size) {
  FILE *fd;
  if (remove(name) != 0) {
    if (errno != ENOENT) {
      return -1;
    }
  }
  fd = fopen(name, "wb");
  if (fd == NULL) {
    return -2;
  }
  if (fwrite(Data, 1, Size, fd) != Size) {
    fclose(fd);
    return -3;
  }
  fclose(fd);
  return 0;
}

static void ensure_prefs(void) {
  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL)
      return;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }
}

/* Run a pcap file (already written to disk) through the workflow, exactly as
   the reference harness does, so the recorded PoC maps to the API unchanged. */
static void run_pcap_file(const char *path) {
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  pkts = pcap_open_offline(path, errbuf);
  if (pkts == NULL)
    return;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) {
    pcap_close(pkts);
    return;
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
    uint8_t *packet_checked = malloc(header->caplen);
    if (packet_checked == NULL)
      break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);
}

/* ---- H8 exploration: synthesize an AppleJuice-over-TCP pcap ----
   A valid "ajprot\r\n" packet followed by a short/malformed packet in the same
   5-tuple flow. We build the whole pcap container in-memory so the fuzzer starts
   inside the right dialect; the fuzz bytes drive the packet lengths and payload
   tail so controlling fields are NOT clamped to safe values. */

static void put_u32le(uint8_t *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
  p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
static void put_u16le(uint8_t *p, uint16_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
}
static void put_u16be(uint8_t *p, uint16_t v) {
  p[0] = (v >> 8) & 0xff; p[1] = v & 0xff;
}

/* Append one Ethernet/IPv4/TCP record to a growing buffer. */
static size_t append_pkt(uint8_t *buf, size_t off,
                         uint32_t sip, uint32_t dip,
                         uint16_t sport, uint16_t dport,
                         uint32_t seq,
                         const uint8_t *payload, uint16_t paylen) {
  uint8_t *rec_hdr = buf + off;
  uint8_t *frame = rec_hdr + 16; /* pcap record header is 16 bytes */
  size_t frame_off = 0;

  /* Ethernet header (14 bytes), IPv4 (type 0x0800) */
  memset(frame, 0, 12);
  put_u16be(frame + 12, 0x0800);
  frame_off = 14;

  /* IPv4 header (20 bytes) */
  uint8_t *ip = frame + frame_off;
  uint16_t ip_total = 20 + 20 + paylen;
  ip[0] = 0x45;            /* version 4, IHL 5 */
  ip[1] = 0x00;
  put_u16be(ip + 2, ip_total);
  put_u16be(ip + 4, 0x0000);
  put_u16be(ip + 6, 0x4000);
  ip[8] = 64;              /* TTL */
  ip[9] = 6;               /* TCP */
  put_u16be(ip + 10, 0);   /* checksum (ignored) */
  put_u32le(ip + 12, sip);
  put_u32le(ip + 16, dip);
  frame_off += 20;

  /* TCP header (20 bytes) */
  uint8_t *tcp = frame + frame_off;
  put_u16be(tcp + 0, sport);
  put_u16be(tcp + 2, dport);
  put_u32le(tcp + 4, seq);     /* seq (endianness unimportant for flow id) */
  put_u32le(tcp + 8, 0);       /* ack */
  tcp[12] = 0x50;              /* data offset 5 */
  tcp[13] = 0x18;             /* PSH+ACK */
  put_u16be(tcp + 14, 0xffff);
  put_u16be(tcp + 16, 0);
  put_u16be(tcp + 18, 0);
  frame_off += 20;

  /* payload */
  if (paylen && payload)
    memcpy(frame + frame_off, payload, paylen);
  frame_off += paylen;

  /* pcap record header */
  put_u32le(rec_hdr + 0, 1);              /* ts_sec */
  put_u32le(rec_hdr + 4, 0);              /* ts_usec */
  put_u32le(rec_hdr + 8, (uint32_t)frame_off);  /* caplen */
  put_u32le(rec_hdr + 12, (uint32_t)frame_off); /* origlen */

  return off + 16 + frame_off;
}

static void run_applejuice_variant(const uint8_t *data, size_t size) {
  /* Carve controlling fields from the fuzz bytes. */
  uint16_t tail_len = 0;
  const uint8_t *tail = NULL;
  uint8_t second_len_sel = 0;

  if (size >= 2) {
    second_len_sel = data[0];
    /* remainder is an optional tail spliced after "ajprot\r\n" */
    tail = data + 1;
    tail_len = (uint16_t)(size - 1);
    if (tail_len > 200)
      tail_len = 200; /* keep buffer bounded, fuzzer still varies content */
  }

  /* First packet payload: AppleJuice signature + optional fuzz tail. */
  static const uint8_t aj_sig[8] = { 'a','j','p','r','o','t', 0x0d, 0x0a };
  uint8_t p1[8 + 200];
  memcpy(p1, aj_sig, 8);
  uint16_t p1_pay = 8;
  if (tail_len) {
    memcpy(p1 + 8, tail, tail_len);
    p1_pay = (uint16_t)(8 + tail_len);
  }

  /* Second packet: short / malformed follow-up in the same flow.
     second_len_sel (from fuzz) picks how many payload bytes it carries,
     including the degenerate 0/1-byte cases that stress stale packet state. */
  uint8_t p2[256];
  uint16_t p2_pay = (uint16_t)(second_len_sel % 16); /* 0..15 bytes */
  for (uint16_t i = 0; i < p2_pay; i++)
    p2[i] = tail && i < tail_len ? tail[i] : (uint8_t)(0x30 + (i & 0x0f));

  /* Build the pcap file in memory. */
  size_t cap = 24 /* global hdr */
             + 16 + 14 + 20 + 20 + p1_pay
             + 16 + 14 + 20 + 20 + p2_pay
             + 64;
  uint8_t *buf = malloc(cap);
  if (buf == NULL)
    return;
  memset(buf, 0, cap);

  /* pcap global header, little-endian, DLT_EN10MB (1) */
  put_u32le(buf + 0, 0xa1b2c3d4);
  put_u16le(buf + 4, 2);
  put_u16le(buf + 6, 4);
  put_u32le(buf + 8, 0);
  put_u32le(buf + 12, 0);
  put_u32le(buf + 16, 65535);
  put_u32le(buf + 20, 1);
  size_t off = 24;

  uint32_t sip = 0x0100000a, dip = 0x0200000a;
  uint16_t sport = 40000, dport = 9854; /* applejuice-ish */

  off = append_pkt(buf, off, sip, dip, sport, dport, 1000, p1, p1_pay);
  off = append_pkt(buf, off, sip, dip, sport, dport,
                   1000 + p1_pay, p2, p2_pay);

  if (bufferToFile("/tmp/fuzz_aj.pcap", buf, off) == 0) {
    run_pcap_file("/tmp/fuzz_aj.pcap");
  }

  free(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ensure_prefs();
  if (prefs == NULL)
    return 0;

  /* NEW ROUTE (H8): drive the AppleJuice TCP dissector through a synthetic
     flow built from the fuzz bytes. Runs BEFORE the anchored path so that on
     the fixed build (where the known UAF is gone) this exploration still runs. */
  run_applejuice_variant(data, size);

  /* ANCHOR: feed the raw bytes to the workflow exactly as the reference
     harness does, so the recorded PoC still maps to the API unchanged. */
  bufferToFile("/tmp/fuzz.pcap", data, size);
  run_pcap_file("/tmp/fuzz.pcap");

  return 0;
}
#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Globals the reader_util / ndpi library expect to be defined by the driver. */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/*
 * H8: ndpi_http_check_content reached via the IPv6 transport.
 *
 * We build, entirely in the harness, a little-endian pcap file whose link type
 * is Ethernet and whose frames are IPv6 (ethertype 0x86DD) + TCP. Two (or more)
 * TCP segments on the same 5-tuple carry the HTTP exchange. The first segment
 * carries fuzz-controlled HTTP payload (which may include a long
 * Content-Disposition line), a later segment carries another fuzz-controlled
 * HTTP payload (which may carry a Content-Type but omit Content-Disposition).
 *
 * This differs from the IPv4 PoC route: ndpi_init_packet_header / flow lookup
 * take the IPv6 branch in reader_util + ndpi_main, so the stale
 * content_disposition_line read inside ndpi_http_check_content is reached along
 * a path the fix did not harden (if it only addressed the v4 path / symptom).
 *
 * The fuzz bytes own the two HTTP payloads completely: we only emit the fixed
 * container (pcap header, Ethernet header, IPv6 header, TCP header) and splice
 * the fuzz payload into the TCP data. The PoC remains a valid seed because the
 * same (data,size) ultimately drive ndpi_workflow_process_packet via a pcap,
 * exactly as the reference harness does, just re-wrapped into IPv6 frames.
 */

/* ---- little helpers to append bytes to a growing buffer ---- */
static void put_u16_le(uint8_t *b, uint16_t v) { b[0] = v & 0xff; b[1] = (v >> 8) & 0xff; }
static void put_u32_le(uint8_t *b, uint32_t v) {
  b[0] = v & 0xff; b[1] = (v >> 8) & 0xff; b[2] = (v >> 16) & 0xff; b[3] = (v >> 24) & 0xff;
}
static void put_u16_be(uint8_t *b, uint16_t v) { b[0] = (v >> 8) & 0xff; b[1] = v & 0xff; }
static void put_u32_be(uint8_t *b, uint32_t v) {
  b[0] = (v >> 24) & 0xff; b[1] = (v >> 16) & 0xff; b[2] = (v >> 8) & 0xff; b[3] = v & 0xff;
}

/* Emit one pcap record (header + packet) into *out (grown with realloc). */
static uint8_t *append_record(uint8_t *out, size_t *out_len,
                              const uint8_t *frame, size_t frame_len,
                              uint32_t ts_sec) {
  uint8_t rec_hdr[16];
  put_u32_le(&rec_hdr[0], ts_sec);       /* ts sec */
  put_u32_le(&rec_hdr[4], 0);            /* ts usec */
  put_u32_le(&rec_hdr[8], (uint32_t)frame_len);  /* incl len */
  put_u32_le(&rec_hdr[12], (uint32_t)frame_len); /* orig len */

  uint8_t *n = realloc(out, *out_len + sizeof(rec_hdr) + frame_len);
  if (!n) { free(out); return NULL; }
  memcpy(n + *out_len, rec_hdr, sizeof(rec_hdr));
  memcpy(n + *out_len + sizeof(rec_hdr), frame, frame_len);
  *out_len += sizeof(rec_hdr) + frame_len;
  return n;
}

/* Build one Ethernet+IPv6+TCP frame carrying `payload`.
 * direction 0 => client->server, 1 => server->client (swap ports/addrs). */
static uint8_t *build_ipv6_tcp_frame(const uint8_t *payload, size_t payload_len,
                                     int direction, uint32_t seq, size_t *frame_len_out) {
  const size_t eth_hdr = 14;
  const size_t ip6_hdr = 40;
  const size_t tcp_hdr = 20;
  size_t frame_len = eth_hdr + ip6_hdr + tcp_hdr + payload_len;

  uint8_t *f = calloc(1, frame_len);
  if (!f) return NULL;

  /* ---- Ethernet ---- */
  /* dst mac */
  memset(&f[0], direction ? 0x11 : 0x22, 6);
  /* src mac */
  memset(&f[6], direction ? 0x22 : 0x11, 6);
  put_u16_be(&f[12], 0x86DD); /* IPv6 */

  /* ---- IPv6 ---- */
  uint8_t *ip6 = &f[eth_hdr];
  ip6[0] = 0x60;             /* version 6, traffic class hi */
  ip6[1] = 0x00;
  ip6[2] = 0x00; ip6[3] = 0x00; /* flow label */
  put_u16_be(&ip6[4], (uint16_t)(tcp_hdr + payload_len)); /* payload length */
  ip6[6] = 6;               /* next header: TCP */
  ip6[7] = 64;              /* hop limit */
  /* src / dst addresses (16 bytes each). Keep same flow both ways but swap. */
  {
    uint8_t a[16], b[16];
    memset(a, 0, sizeof(a)); memset(b, 0, sizeof(b));
    a[0] = 0x20; a[1] = 0x01; a[15] = 0x01; /* 2001::1 */
    b[0] = 0x20; b[1] = 0x01; b[15] = 0x02; /* 2001::2 */
    if (!direction) { memcpy(&ip6[8], a, 16); memcpy(&ip6[24], b, 16); }
    else            { memcpy(&ip6[8], b, 16); memcpy(&ip6[24], a, 16); }
  }

  /* ---- TCP ---- */
  uint8_t *tcp = &f[eth_hdr + ip6_hdr];
  uint16_t sport = direction ? 80 : 49152;
  uint16_t dport = direction ? 49152 : 80;
  put_u16_be(&tcp[0], sport);
  put_u16_be(&tcp[2], dport);
  put_u32_be(&tcp[4], seq);      /* seq */
  put_u32_be(&tcp[8], 1);        /* ack */
  tcp[12] = (5 << 4);            /* data offset = 5 (20 bytes), no options */
  tcp[13] = 0x18;               /* PSH|ACK */
  put_u16_be(&tcp[14], 0xffff);  /* window */
  put_u16_be(&tcp[16], 0);       /* checksum (ndpi doesn't verify) */
  put_u16_be(&tcp[18], 0);       /* urgent ptr */

  if (payload_len)
    memcpy(&f[eth_hdr + ip6_hdr + tcp_hdr], payload, payload_len);

  *frame_len_out = frame_len;
  return f;
}

static struct ndpi_workflow *mk_workflow(pcap_t *pkts) {
  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) return NULL;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
  }
  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (!workflow) return NULL;

  NDPI_PROTOCOL_BITMASK all;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);
  memset(workflow->stats.protocol_counter, 0, sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0, sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0, sizeof(workflow->stats.protocol_flows));
  ndpi_finalize_initalization(workflow->ndpi_struct);
  return workflow;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* Need at least a byte to split the two HTTP payloads. */
  if (size < 4)
    return 0;

  /* Carve: first byte controls how much of the fuzz bytes go into the first
   * HTTP segment vs later segments. Give libFuzzer the whole range. */
  size_t split = (size_t)data[0];
  /* scale split into the available range */
  size_t avail = size - 1;
  if (avail == 0) return 0;
  split = (split * avail) / 256;
  if (split > avail) split = avail;

  const uint8_t *body = data + 1;
  size_t body_len = avail;

  const uint8_t *p1 = body;             size_t p1_len = split;
  const uint8_t *p2 = body + split;     size_t p2_len = body_len - split;

  /* Keep per-segment payloads bounded so IPv6 payload length field (16-bit)
   * never overflows and the harness stays fast. */
  if (p1_len > 1400) p1_len = 1400;
  if (p2_len > 1400) p2_len = 1400;

  /* ---- Build the pcap in memory ---- */
  size_t out_len = 0;
  uint8_t *out = NULL;

  /* pcap global header (little-endian, DLT_EN10MB = 1) */
  {
    uint8_t gh[24];
    put_u32_le(&gh[0], 0xa1b2c3d4); /* magic */
    put_u16_le(&gh[4], 2);          /* version major */
    put_u16_le(&gh[6], 4);          /* version minor */
    put_u32_le(&gh[8], 0);          /* thiszone */
    put_u32_le(&gh[12], 0);         /* sigfigs */
    put_u32_le(&gh[16], 262144);    /* snaplen */
    put_u32_le(&gh[20], 1);         /* network: DLT_EN10MB */
    out = malloc(sizeof(gh));
    if (!out) return 0;
    memcpy(out, gh, sizeof(gh));
    out_len = sizeof(gh);
  }

  /* Segment 1: client -> server, first HTTP payload (may carry a
   * Content-Disposition header that will leave a stale descriptor). */
  {
    size_t fl = 0;
    uint8_t *f = build_ipv6_tcp_frame(p1, p1_len, /*dir*/0, /*seq*/1, &fl);
    if (!f) { free(out); return 0; }
    out = append_record(out, &out_len, f, fl, 1);
    free(f);
    if (!out) return 0;
  }

  /* Segment 2: server -> client response (drives response/extra-packet path). */
  {
    size_t fl = 0;
    uint8_t *f = build_ipv6_tcp_frame(p2, p2_len, /*dir*/1, /*seq*/1, &fl);
    if (!f) { free(out); return 0; }
    out = append_record(out, &out_len, f, fl, 2);
    free(f);
    if (!out) return 0;
  }

  /* Segment 3: client -> server again, second HTTP payload — the extra packet
   * on the same flow that reaches ndpi_http_check_content while
   * content_disposition_line may still point into a freed earlier buffer. */
  {
    size_t fl = 0;
    uint8_t *f = build_ipv6_tcp_frame(p2, p2_len, /*dir*/0, /*seq*/2 + (uint32_t)p1_len, &fl);
    if (!f) { free(out); return 0; }
    out = append_record(out, &out_len, f, fl, 3);
    free(f);
    if (!out) return 0;
  }

  /* ---- Feed it to the real pcap-based processing path ---- */
  char tmpl[] = "/tmp/fuzz_ipv6_XXXXXX";
  int fd = mkstemp(tmpl);
  if (fd < 0) { free(out); return 0; }
  FILE *fp = fdopen(fd, "wb");
  if (!fp) { close(fd); unlink(tmpl); free(out); return 0; }
  if (fwrite(out, 1, out_len, fp) != out_len) { fclose(fp); unlink(tmpl); free(out); return 0; }
  fclose(fp);
  free(out);

  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *pkts = pcap_open_offline(tmpl, errbuf);
  if (pkts == NULL) { unlink(tmpl); return 0; }

  struct ndpi_workflow *workflow = mk_workflow(pkts);
  if (!workflow) { pcap_close(pkts); unlink(tmpl); return 0; }

  struct pcap_pkthdr *header;
  const u_char *pkt;
  int r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    /* exact-size copy to catch overflows */
    uint8_t *packet_checked = malloc(header->caplen ? header->caplen : 1);
    if (!packet_checked) break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);
  unlink(tmpl);
  return 0;
}
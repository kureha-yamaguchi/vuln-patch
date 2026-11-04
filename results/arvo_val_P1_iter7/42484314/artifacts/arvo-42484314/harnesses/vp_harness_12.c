#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "reader_util.h"
#include "ndpi_api.h"
#include <pcap/pcap.h>

/* Globals expected by reader_util.c (same as reference harness) */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/* ---- in-memory pcap builder ---- */

/* pcap global header (little-endian, DLT_EN10MB = 1) */
static const uint8_t PCAP_GHDR[24] = {
  0xd4, 0xc3, 0xb2, 0xa1, /* magic */
  0x02, 0x00, 0x04, 0x00, /* version 2.4 */
  0x00, 0x00, 0x00, 0x00, /* thiszone */
  0x00, 0x00, 0x00, 0x00, /* sigfigs */
  0xff, 0xff, 0x00, 0x00, /* snaplen */
  0x01, 0x00, 0x00, 0x00  /* network = EN10MB */
};

struct membuf {
  uint8_t *p;
  size_t len;
  size_t cap;
};

static void mb_init(struct membuf *m) {
  m->cap = 4096;
  m->p = (uint8_t *)malloc(m->cap);
  m->len = 0;
  if (m->p)
    memcpy(m->p, PCAP_GHDR, sizeof(PCAP_GHDR)), m->len = sizeof(PCAP_GHDR);
}

static void mb_need(struct membuf *m, size_t extra) {
  if (m->len + extra <= m->cap) return;
  while (m->len + extra > m->cap) m->cap *= 2;
  m->p = (uint8_t *)realloc(m->p, m->cap);
}

static void put16le(uint8_t *b, uint16_t v) { b[0] = v & 0xff; b[1] = (v >> 8) & 0xff; }
static void put32le(uint8_t *b, uint32_t v) {
  b[0] = v & 0xff; b[1] = (v >> 8) & 0xff; b[2] = (v >> 16) & 0xff; b[3] = (v >> 24) & 0xff;
}
static void put16be(uint8_t *b, uint16_t v) { b[0] = (v >> 8) & 0xff; b[1] = v & 0xff; }

/*
 * Append one pcap record containing Ethernet + IPv4 + UDP + payload.
 * saddr/daddr host-order; sport/dport host-order.
 */
static void mb_add_udp(struct membuf *m, uint32_t ts_sec, uint32_t ts_usec,
                       uint32_t saddr, uint32_t daddr,
                       uint16_t sport, uint16_t dport,
                       const uint8_t *payload, uint16_t plen) {
  if (!m->p) return;
  uint16_t eth = 14;
  uint16_t iph = 20;
  uint16_t udph = 8;
  uint32_t caplen = eth + iph + udph + plen;

  mb_need(m, 16 + caplen);
  uint8_t rh[16];
  put32le(rh + 0, ts_sec);
  put32le(rh + 4, ts_usec);
  put32le(rh + 8, caplen);
  put32le(rh + 12, caplen);
  memcpy(m->p + m->len, rh, 16); m->len += 16;

  uint8_t *b = m->p + m->len;
  memset(b, 0, caplen);

  /* Ethernet */
  b[0] = 0x02; b[1] = 0x00; b[2] = 0x00; b[3] = 0x00; b[4] = 0x00; b[5] = 0x01; /* dst */
  b[6] = 0x02; b[7] = 0x00; b[8] = 0x00; b[9] = 0x00; b[10] = 0x00; b[11] = 0x02; /* src */
  put16be(b + 12, 0x0800); /* IPv4 */

  /* IPv4 */
  uint8_t *ip = b + eth;
  ip[0] = 0x45;            /* ver/ihl */
  ip[1] = 0x00;            /* tos */
  put16be(ip + 2, (uint16_t)(iph + udph + plen)); /* total length */
  put16be(ip + 4, 0x0000); /* id */
  put16be(ip + 6, 0x0000); /* flags/frag */
  ip[8] = 0x40;            /* ttl */
  ip[9] = 0x11;            /* proto UDP */
  put16be(ip + 10, 0x0000);/* checksum (ignored) */
  put32le(ip + 12, saddr); /* src (stored big-endian-ish via htonl semantics below) */
  put32le(ip + 16, daddr);
  /* Store addresses in network byte order explicitly */
  ip[12] = (saddr >> 24) & 0xff; ip[13] = (saddr >> 16) & 0xff;
  ip[14] = (saddr >> 8) & 0xff;  ip[15] = saddr & 0xff;
  ip[16] = (daddr >> 24) & 0xff; ip[17] = (daddr >> 16) & 0xff;
  ip[18] = (daddr >> 8) & 0xff;  ip[19] = daddr & 0xff;

  /* UDP */
  uint8_t *udp = ip + iph;
  put16be(udp + 0, sport);
  put16be(udp + 2, dport);
  put16be(udp + 4, (uint16_t)(udph + plen));
  put16be(udp + 6, 0x0000); /* checksum */

  /* payload */
  if (plen)
    memcpy(udp + udph, payload, plen);

  m->len += caplen;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 8)
    return 0;

  /* workflow prefs (one-time) */
  if (prefs == NULL) {
    prefs = (struct ndpi_workflow_prefs *)calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL)
      return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
  }

  /*
   * Carve controlling fields from the fuzz bytes.
   * The Battlefield dissector keys on UDP payload magic bytes; we let
   * the fuzzer own the payload tail while splicing a plausible magic head.
   * We deliberately do NOT clamp ports / payload so libFuzzer can explore.
   */
  uint16_t sport = (uint16_t)((data[0] << 8) | data[1]);
  uint16_t dport = (uint16_t)((data[2] << 8) | data[3]);
  uint8_t  magic0 = data[4];
  uint8_t  magic1 = data[5];
  uint8_t  gap    = data[6]; /* controls idle-time gap between packets */
  uint8_t  nrep   = data[7]; /* how many flow re-entries */

  const uint8_t *tail = data + 8;
  size_t taillen = size - 8;

  /* Build the Battlefield-ish UDP payload: magic head + fuzzed tail. */
  size_t pl_cap = taillen + 16;
  uint8_t *pl = (uint8_t *)malloc(pl_cap);
  if (!pl)
    return 0;
  size_t pl_len = 0;
  /* Battlefield packets commonly begin with a small type/magic field;
     keep it fuzzer-controlled but shaped so the branch is entered. */
  pl[pl_len++] = 0x11;
  pl[pl_len++] = magic0;
  pl[pl_len++] = magic1;
  pl[pl_len++] = 0x00;
  if (taillen > 0) {
    size_t cp = taillen;
    if (cp > pl_cap - pl_len) cp = pl_cap - pl_len;
    memcpy(pl + pl_len, tail, cp);
    pl_len += cp;
  }
  if (pl_len > 1400) pl_len = 1400;

  /* Build the in-memory pcap. */
  struct membuf mb;
  mb_init(&mb);
  if (!mb.p) { free(pl); return 0; }

  uint32_t saddr = 0x0a000001; /* 10.0.0.1 */
  uint32_t daddr = 0x0a000002; /* 10.0.0.2 */

  /* reps limited to keep per-input work small/fast */
  int reps = (nrep % 6) + 2; /* 2..7 */
  uint32_t ts_sec = 1000;
  for (int i = 0; i < reps; i++) {
    /* Same 5-tuple => same flow across packets, so per-flow id state
       (flow->src / flow->dst, battlefield_ts) persists while the reader
       may purge/idle id structs between widely-spaced timestamps. */
    mb_add_udp(&mb, ts_sec, 0,
               saddr, daddr, sport, dport,
               pl, (uint16_t)pl_len);
    /* Advance timestamp by a fuzzer-controlled gap to provoke idle purge. */
    ts_sec += (uint32_t)gap * 60u + 1u;

    /* Interleave an unrelated flow to churn id-struct allocation. */
    uint8_t other[8] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88 };
    mb_add_udp(&mb, ts_sec, 0,
               saddr + 0x100 + i, daddr + 0x200 + i,
               (uint16_t)(sport ^ 0x55), (uint16_t)(dport ^ 0xaa),
               other, sizeof(other));
  }

  free(pl);

  /* Open the in-memory pcap. */
  char errbuf[PCAP_ERRBUF_SIZE];
  FILE *fp = fmemopen(mb.p, mb.len, "rb");
  pcap_t *pkts = NULL;
  if (fp != NULL) {
    pkts = pcap_fopen_offline(fp, errbuf);
  }
  if (pkts == NULL) {
    /* fmemopen/pcap_fopen_offline not usable: fall back to temp file. */
    if (fp) fclose(fp);
    FILE *tf = fopen("/tmp/fuzz_bf.pcap", "wb");
    if (tf) {
      fwrite(mb.p, 1, mb.len, tf);
      fclose(tf);
      pkts = pcap_open_offline("/tmp/fuzz_bf.pcap", errbuf);
    }
  }
  if (pkts == NULL) {
    free(mb.p);
    return 0;
  }

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) {
    pcap_close(pkts);
    free(mb.p);
    return 0;
  }

  NDPI_PROTOCOL_BITMASK all;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);

  memset(workflow->stats.protocol_counter, 0, sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0, sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0, sizeof(workflow->stats.protocol_flows));

  ndpi_finalize_initalization(workflow->ndpi_struct);

  struct pcap_pkthdr *header;
  const u_char *pkt;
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
  free(mb.p);

  return 0;
}
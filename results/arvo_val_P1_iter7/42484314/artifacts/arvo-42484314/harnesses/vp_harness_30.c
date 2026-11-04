#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "reader_util.h"
#include "ndpi_api.h"
#include <pcap/pcap.h>

/* Globals the reader_util expects (same as reference harness) */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16;
u_int8_t max_num_tcp_dissected_pkts = 80;

static int bufferToFile(const char *name, const uint8_t *Data, size_t Size) {
  FILE *fd;
  if (remove(name) != 0) {
    if (errno != ENOENT) return -1;
  }
  fd = fopen(name, "wb");
  if (fd == NULL) return -2;
  if (fwrite(Data, 1, Size, fd) != Size) {
    fclose(fd);
    return -3;
  }
  fclose(fd);
  return 0;
}

/* ---- Minimal pcap writer to build the RTSP-tunnelling anchor flow ---- */

static void put16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
static void put32be(uint8_t *p, uint32_t v) {
  p[0] = v >> 24; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}

/* IPv4 checksum */
static uint16_t ip_csum(const uint8_t *buf, int len) {
  uint32_t sum = 0;
  int i;
  for (i = 0; i + 1 < len; i += 2)
    sum += (buf[i] << 8) | buf[i + 1];
  if (i < len) sum += buf[i] << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return (uint16_t)(~sum);
}

/*
 * Append one TCP/IPv4 frame carrying `payload` into out buffer.
 * Ethernet (14) + IPv4 (20) + TCP (20) + payload.
 * seq is the TCP sequence number (so later packets stay in flow order).
 */
static size_t append_pkt(uint8_t *out, size_t off,
                         const uint8_t *payload, size_t plen,
                         uint32_t seq, uint16_t sport, uint16_t dport,
                         uint32_t sec) {
  const int eth = 14, iph = 20, tcph = 20;
  size_t framelen = eth + iph + tcph + plen;

  /* pcap record header: ts_sec, ts_usec, caplen, len (little-endian for the
     file magic a1b2c3d4 -> but the PoC uses a1 b2 3c 4d which is nanosecond
     big-endian form; we write our own file header below matching this). */
  uint8_t *rec = out + off;
  /* We use big-endian pcap file (magic a1b2c3d4). */
  put32be(rec + 0, sec);           /* ts_sec */
  put32be(rec + 4, 0);             /* ts_usec */
  put32be(rec + 8, (uint32_t)framelen);  /* caplen */
  put32be(rec + 12, (uint32_t)framelen); /* len */
  uint8_t *f = rec + 16;

  /* Ethernet header */
  memset(f, 0, eth);
  f[0] = 0x02; f[6] = 0x02;   /* locally-administered MACs */
  f[12] = 0x08; f[13] = 0x00; /* EtherType IPv4 */

  /* IPv4 header */
  uint8_t *ip = f + eth;
  memset(ip, 0, iph);
  ip[0] = 0x45;               /* version 4, ihl 5 */
  ip[1] = 0x00;
  put16(ip + 2, (uint16_t)(iph + tcph + plen)); /* total length */
  put16(ip + 4, 0x0001);     /* id */
  ip[6] = 0x40;              /* DF */
  ip[8] = 64;               /* TTL */
  ip[9] = 6;                /* TCP */
  /* src 10.0.0.1 dst 10.0.0.2 */
  ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 1;
  ip[16] = 10; ip[17] = 0; ip[18] = 0; ip[19] = 2;
  put16(ip + 10, 0);
  put16(ip + 10, ip_csum(ip, iph));

  /* TCP header */
  uint8_t *tcp = ip + iph;
  memset(tcp, 0, tcph);
  put16(tcp + 0, sport);
  put16(tcp + 2, dport);
  put32be(tcp + 4, seq);     /* seq */
  put32be(tcp + 8, 1);       /* ack */
  tcp[12] = (5 << 4);        /* data offset = 5 */
  tcp[13] = 0x18;            /* PSH|ACK */
  put16(tcp + 14, 0xffff);   /* window */
  /* checksum left zero (library tolerates) */

  /* payload */
  if (plen) memcpy(tcp + tcph, payload, plen);

  return off + 16 + framelen;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) return 0;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /* -------- ANCHOR: feed the raw PoC bytes to the same API the reference
     harness does, with the exact same mapping (pcap file -> workflow). This
     is what makes the recorded PoC a valid seed. -------- */
  if (bufferToFile("/tmp/fuzz.pcap", data, size) == 0) {
    pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
    if (pkts != NULL) {
      struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
      if (workflow != NULL) {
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
          if (packet_checked) {
            memcpy(packet_checked, pkt, header->caplen);
            ndpi_workflow_process_packet(workflow, header, packet_checked);
            free(packet_checked);
          }
          r = pcap_next_ex(pkts, &header, &pkt);
        }
        ndpi_workflow_free(workflow);
      }
      pcap_close(pkts);
    }
  }

  /* -------- EXPLORE (H3): RTSP-over-HTTP tunnelling Accept-header route.
     Build our own pcap flow:
       pkt1: HTTP request WITH Content-Disposition (sets the stale pointer)
       pkt2: HTTP request WITH "Accept: application/x-rtsp-tunnelled" and a
             Content-Type but NO Content-Disposition, re-entering
             ndpi_int_http_add_connection on the extra-packet path.
     The fuzz bytes own the "other" header lines and their lengths so the
     fuzzer can vary the Content-Disposition length (incl. the >255 / u_int8_t
     truncation values) and the Content-Type content. -------- */
  {
    /* Carve a chunk of fuzz-controlled header material. */
    size_t avail = size;
    const uint8_t *fuzz = data;
    size_t fuzz_cd = 0, fuzz_ct = 0;

    /* First byte selects how much of the remaining bytes go into the
       Content-Disposition filename (allow the full 0..255 range so lengths
       >= 256 exercise the u_int8_t truncation sibling). */
    size_t cd_want = 0, ct_want = 0;
    if (avail >= 2) {
      cd_want = fuzz[0];      /* 0..255 */
      ct_want = fuzz[1];      /* 0..255 */
      fuzz += 2; avail -= 2;
    }
    fuzz_cd = cd_want < avail ? cd_want : avail;
    const uint8_t *cd_src = fuzz;
    fuzz += fuzz_cd; avail -= fuzz_cd;
    fuzz_ct = ct_want < avail ? ct_want : avail;
    const uint8_t *ct_src = fuzz;

    /* Build packet 1 payload: GET request + Content-Disposition. */
    char p1[1024];
    int n1 = 0;
    n1 += snprintf(p1 + n1, sizeof(p1) - n1,
                   "GET /a HTTP/1.1\r\nHost: x.example\r\n"
                   "Content-Type: application/octet-stream\r\n"
                   "Content-Disposition: attachment; filename=");
    /* splice fuzz-controlled filename, sanitised to avoid embedded CR/LF
       prematurely ending the header line */
    {
      size_t i;
      size_t room = sizeof(p1) - n1 - 8;
      size_t take = fuzz_cd < room ? fuzz_cd : room;
      for (i = 0; i < take; i++) {
        char c = (char)cd_src[i];
        if (c == '\r' || c == '\n' || c == '\0') c = 'A';
        p1[n1++] = c;
      }
    }
    n1 += snprintf(p1 + n1, sizeof(p1) - n1, "\r\n\r\n");

    /* Build packet 2 payload: GET request with RTSP-tunnelled Accept and a
       Content-Type but no Content-Disposition. */
    char p2[1024];
    int n2 = 0;
    n2 += snprintf(p2 + n2, sizeof(p2) - n2,
                   "GET /b HTTP/1.1\r\nHost: x.example\r\n"
                   "Accept: application/x-rtsp-tunnelled\r\n"
                   "Content-Type: ");
    {
      size_t i;
      size_t room = sizeof(p2) - n2 - 8;
      size_t take = fuzz_ct < room ? fuzz_ct : room;
      if (take == 0) {
        /* ensure a non-empty content line so the check gate is open */
        p2[n2++] = 'v'; p2[n2++] = 'i'; p2[n2++] = 'd';
      }
      for (i = 0; i < take; i++) {
        char c = (char)ct_src[i];
        if (c == '\r' || c == '\n' || c == '\0') c = 'v';
        p2[n2++] = c;
      }
    }
    n2 += snprintf(p2 + n2, sizeof(p2) - n2, "\r\n\r\n");

    if (n1 > 0 && n2 > 0) {
      /* Assemble a two-packet pcap in memory. */
      static const uint8_t pcap_hdr[24] = {
        0xa1, 0xb2, 0xc3, 0xd4, /* magic (big-endian) */
        0x00, 0x02,             /* version major */
        0x00, 0x04,             /* version minor */
        0x00, 0x00, 0x00, 0x00, /* thiszone */
        0x00, 0x00, 0x00, 0x00, /* sigfigs */
        0x00, 0x00, 0xff, 0xff, /* snaplen */
        0x00, 0x00, 0x00, 0x01  /* linktype = ETHERNET (1) */
      };
      size_t cap = sizeof(pcap_hdr) + 2 * (16 + 14 + 20 + 20 + 1200);
      uint8_t *buf = malloc(cap);
      if (buf) {
        size_t off = 0;
        memcpy(buf, pcap_hdr, sizeof(pcap_hdr));
        off += sizeof(pcap_hdr);
        /* seq numbers advance so both frames are the same TCP flow,
           in order. */
        off = append_pkt(buf, off, (const uint8_t *)p1, (size_t)n1,
                         1000, 12345, 80, 1);
        off = append_pkt(buf, off, (const uint8_t *)p2, (size_t)n2,
                         1000 + (uint32_t)n1, 12345, 80, 2);

        if (bufferToFile("/tmp/fuzz_rtsp.pcap", buf, off) == 0) {
          pkts = pcap_open_offline("/tmp/fuzz_rtsp.pcap", errbuf);
          if (pkts != NULL) {
            struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
            if (workflow != NULL) {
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
                if (packet_checked) {
                  memcpy(packet_checked, pkt, header->caplen);
                  ndpi_workflow_process_packet(workflow, header, packet_checked);
                  free(packet_checked);
                }
                r = pcap_next_ex(pkts, &header, &pkt);
              }
              ndpi_workflow_free(workflow);
            }
            pcap_close(pkts);
          }
        }
        free(buf);
      }
    }
  }

  return 0;
}
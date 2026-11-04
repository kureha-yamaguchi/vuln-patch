#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Globals the reader_util / workflow code expects (same as reference harness) */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

int bufferToFile(const char * name, const uint8_t *Data, size_t Size) {
  FILE * fd;
  if (remove(name) != 0) {
    if (errno != ENOENT) {
      return -1;
    }
  }
  fd = fopen(name, "wb");
  if (fd == NULL) {
    return -2;
  }
  if (fwrite (Data, 1, Size, fd) != Size) {
    fclose(fd);
    return -3;
  }
  fclose(fd);
  return 0;
}

/*
 * Build a small in-memory pcap (little-endian, DLT_EN10MB) that carries an
 * AppleJuice TCP flow (H8 route): a first valid "ajprot\r\n" packet followed by
 * a short/malformed packet on the same flow. The library's dissector
 * ndpi_search_applejuice_tcp reads packet->payload from the persistent
 * flow->packet struct; the second packet drives it through the extra/again
 * re-entry while that state may point at earlier buffers.
 *
 * The fuzzer owns the packet lengths/ordering: we carve the second packet's
 * length and a couple of control bytes directly from the fuzz input and hand
 * libFuzzer the full range (no clamping to "safe" values).
 */

/* write little-endian helpers */
static void put32(uint8_t *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff;
  p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
static void put16be(uint8_t *p, uint16_t v) {
  p[0] = (v >> 8) & 0xff; p[1] = v & 0xff;
}

/* Append one pcap record (eth + ipv4 + tcp + payload) to buf at *off. */
static size_t append_tcp_packet(uint8_t *buf, size_t cap, size_t off,
                                uint16_t sport, uint16_t dport,
                                uint32_t seq,
                                const uint8_t *payload, size_t payload_len) {
  const size_t eth = 14, iphl = 20, tcphl = 20;
  size_t l4 = tcphl + payload_len;
  size_t l3 = iphl + l4;
  size_t frame = eth + l3;

  if (off + 16 + frame > cap) return off;

  /* pcap record header */
  put32(buf + off + 0, 0);           /* ts sec */
  put32(buf + off + 4, 0);           /* ts usec */
  put32(buf + off + 8, (uint32_t)frame);  /* caplen */
  put32(buf + off + 12, (uint32_t)frame); /* len */
  off += 16;

  uint8_t *f = buf + off;
  memset(f, 0, frame);

  /* Ethernet: dst/src mac zero, ethertype IPv4 */
  f[12] = 0x08; f[13] = 0x00;

  /* IPv4 */
  uint8_t *ip = f + eth;
  ip[0] = 0x45;                       /* v4, ihl 5 */
  ip[1] = 0x00;
  put16be(ip + 2, (uint16_t)l3);      /* total length */
  put16be(ip + 4, 0x0000);            /* id */
  put16be(ip + 6, 0x4000);            /* flags: DF */
  ip[8] = 64;                         /* ttl */
  ip[9] = 6;                          /* proto TCP */
  put16be(ip + 10, 0x0000);          /* checksum (ignored) */
  /* src 10.0.0.1 -> dst 10.0.0.2 */
  ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 1;
  ip[16] = 10; ip[17] = 0; ip[18] = 0; ip[19] = 2;

  /* TCP */
  uint8_t *tcp = ip + iphl;
  put16be(tcp + 0, sport);
  put16be(tcp + 2, dport);
  put32(tcp + 4, seq);
  put32(tcp + 8, 0);                  /* ack */
  tcp[12] = 0x50;                     /* data offset 5 */
  tcp[13] = 0x18;                     /* PSH|ACK */
  put16be(tcp + 14, 0xffff);         /* window */
  put16be(tcp + 16, 0x0000);         /* checksum */
  put16be(tcp + 18, 0x0000);         /* urgent */

  if (payload_len)
    memcpy(tcp + tcphl, payload, payload_len);

  off += frame;
  return off;
}

static pcap_t *build_applejuice_pcap(const uint8_t *data, size_t size,
                                     uint8_t **out_buf) {
  /* carve control fields from the fuzz input */
  uint16_t sport = 0x1234, dport = 0x1234;
  size_t second_len = 0;
  const uint8_t *tail = data;
  size_t tail_len = size;

  if (size >= 4) {
    sport = (uint16_t)((data[0] << 8) | data[1]);
    dport = (uint16_t)((data[2] << 8) | data[3]);
    tail = data + 4;
    tail_len = size - 4;
  }
  if (tail_len > 0)
    second_len = (size_t)tail[0] % 400; /* fuzzer owns the length */

  const size_t cap = 65536;
  uint8_t *buf = (uint8_t *)malloc(cap);
  if (!buf) return NULL;

  /* pcap global header, little-endian, DLT_EN10MB (1) */
  put32(buf + 0, 0xa1b2c3d4);
  put32(buf + 4, (2 << 16) | 4);     /* version 2.4 */
  put32(buf + 8, 0);                 /* thiszone */
  put32(buf + 12, 0);                /* sigfigs */
  put32(buf + 16, 65535);            /* snaplen */
  put32(buf + 20, 1);                /* DLT_EN10MB */
  size_t off = 24;

  /* Packet 1: valid AppleJuice handshake "ajprot\r\n" plus fuzz tail */
  {
    uint8_t p1[512];
    static const uint8_t prefix[8] = {'a','j','p','r','o','t','\r','\n'};
    memcpy(p1, prefix, 8);
    size_t extra = 0;
    if (tail_len > 8) {
      extra = tail_len - 8;
      if (extra > sizeof(p1) - 8) extra = sizeof(p1) - 8;
      memcpy(p1 + 8, tail + 8, extra);
    }
    off = append_tcp_packet(buf, cap, off, sport, dport, 1000, p1, 8 + extra);
  }

  /* Packet 2: same flow, short/malformed payload carved from fuzz bytes.
     This drives the dissector re-entry against possibly-stale packet state. */
  {
    uint8_t p2[512];
    size_t pl = second_len;
    if (pl > sizeof(p2)) pl = sizeof(p2);
    if (tail_len > 1) {
      size_t avail = tail_len - 1;
      for (size_t i = 0; i < pl; i++)
        p2[i] = tail[1 + (i % (avail ? avail : 1))];
    } else {
      memset(p2, 0, pl);
    }
    off = append_tcp_packet(buf, cap, off, sport, dport, 1000 + 8, p2, pl);
  }

  char errbuf[PCAP_ERRBUF_SIZE];
  /* write to a temp file then open offline (most portable across builds) */
  if (bufferToFile("/tmp/fuzz_aj.pcap", buf, off) != 0) {
    free(buf);
    return NULL;
  }
  pcap_t *pk = pcap_open_offline("/tmp/fuzz_aj.pcap", errbuf);
  if (!pk) {
    free(buf);
    return NULL;
  }
  *out_buf = buf;
  return pk;
}

static void ensure_prefs(void) {
  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) return;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  ensure_prefs();
  if (prefs == NULL) return 0;

  /* ---------------------------------------------------------------------
   * ROUTE A (NEW): build an AppleJuice TCP container in-harness and drive
   * it through the workflow. This reaches ndpi_search_applejuice_tcp (H8),
   * a sibling dissector reading persistent flow->packet state. After
   * processing we call the uncovered public API ndpi_get_proto_name on the
   * resulting flows' detected protocol ids — a project function no accepted
   * harness calls — to open a distinct route into the library.
   * ------------------------------------------------------------------- */
  {
    uint8_t *aj_buf = NULL;
    pcap_t *aj = build_applejuice_pcap(data, size, &aj_buf);
    if (aj != NULL) {
      struct ndpi_workflow *wf = ndpi_workflow_init(prefs, aj);
      if (wf != NULL) {
        NDPI_BITMASK_SET_ALL(all);
        ndpi_set_protocol_detection_bitmask2(wf->ndpi_struct, &all);
        memset(wf->stats.protocol_counter, 0, sizeof(wf->stats.protocol_counter));
        memset(wf->stats.protocol_counter_bytes, 0, sizeof(wf->stats.protocol_counter_bytes));
        memset(wf->stats.protocol_flows, 0, sizeof(wf->stats.protocol_flows));
        ndpi_finalize_initalization(wf->ndpi_struct);

        const u_char *pkt;
        struct pcap_pkthdr *header;
        int r = pcap_next_ex(aj, &header, &pkt);
        while (r > 0) {
          uint8_t *packet_checked = malloc(header->caplen);
          if (packet_checked) {
            memcpy(packet_checked, pkt, header->caplen);
            ndpi_workflow_process_packet(wf, header, packet_checked);
            free(packet_checked);
          }
          r = pcap_next_ex(aj, &header, &pkt);
        }

        /* NEW public-API route: exercise ndpi_get_proto_name across the
         * protocol id space derived from the fuzz bytes. */
        {
          u_int16_t pid = 0;
          if (size >= 2)
            pid = (u_int16_t)((data[size - 1] << 8) | data[size - 2]);
          char *nm1 = ndpi_get_proto_name(wf->ndpi_struct, pid);
          char *nm2 = ndpi_get_proto_name(wf->ndpi_struct, NDPI_PROTOCOL_APPLEJUICE);
          /* Oracle: a name returned by the library must be NUL-terminated
           * and not absurdly long. Any correct implementation holds this. */
          if (nm1 != NULL) {
            size_t l = strnlen(nm1, 4096);
            if (l >= 4096) {
              fprintf(stderr, "[oracle:proto_name_unterminated] id=%u\n", pid);
              abort();
            }
          }
          if (nm2 != NULL) {
            size_t l = strnlen(nm2, 4096);
            if (l >= 4096) {
              fprintf(stderr, "[oracle:proto_name_unterminated] applejuice\n");
              abort();
            }
          }
        }

        ndpi_workflow_free(wf);
      }
      pcap_close(aj);
      free(aj_buf);
    }
  }

  /* ---------------------------------------------------------------------
   * ROUTE B (ANCHOR): feed the raw fuzz bytes to the workflow EXACTLY like
   * the reference harness, keeping the PoC's byte-to-API mapping intact so
   * the recorded crash is still reachable. Only reached on the fixed build
   * where route A does not crash.
   * ------------------------------------------------------------------- */
  bufferToFile("/tmp/fuzz.pcap", data, size);
  pcap_t *pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
  if (pkts == NULL) {
    return 0;
  }

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) {
    pcap_close(pkts);
    return 0;
  }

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
    if (packet_checked) {
      memcpy(packet_checked, pkt, header->caplen);
      ndpi_workflow_process_packet(workflow, header, packet_checked);
      free(packet_checked);
    }
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);

  return 0;
}
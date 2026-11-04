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

/* Local definition: the reference harness defined this in the same TU; we
   replace that TU, so we must provide it ourselves to avoid a link error. */
static int bufferToFile(const char *name, const uint8_t *Data, size_t Size) {
  FILE *fd;
  if(remove(name) != 0) {
    if(errno != ENOENT)
      return -1;
  }
  fd = fopen(name, "wb");
  if(fd == NULL)
    return -2;
  if(fwrite(Data, 1, Size, fd) != Size) {
    fclose(fd);
    return -3;
  }
  fclose(fd);
  return 0;
}

/* ------------------------------------------------------------------ */
/* H1 route: build a synthetic pcap in memory that drives the HTTP
   response-first branch (check_content_type_and_change_protocol).
   Packet 1 = HTTP request with a (fuzz-controlled) Content-Disposition
   header, so content_disposition_line gets set pointing into packet 1's
   buffer (which the reader frees after processing).
   Packet 2 = "HTTP/1.1 200 OK" response with Content-Type and NO
   Content-Disposition header, which re-enters the add_connection path
   via check_content_type_and_change_protocol and may read the stale
   content_disposition_line pointer.                                    */
/* ------------------------------------------------------------------ */

/* Little-endian pcap global + per-record header writers */
static void put_u16(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void put_u32(uint8_t *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
/* big-endian helpers for network fields */
static void be_u16(uint8_t *p, uint16_t v) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
static void be_u32(uint8_t *p, uint32_t v) {
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}

/* Append one Ethernet/IPv4/TCP packet carrying `payload` to buffer `out`
   at offset *off. Returns new offset, or 0 on overflow. */
static size_t append_packet(uint8_t *out, size_t cap, size_t off,
                            const uint8_t *payload, size_t payload_len,
                            uint32_t seq, uint32_t ts_sec) {
  const size_t eth = 14, ip = 20, tcp = 20;
  size_t l4 = tcp + payload_len;
  size_t l3 = ip + l4;
  size_t frame = eth + l3;
  size_t reclen = 16 + frame;
  if(off + reclen > cap) return 0;

  uint8_t *rec = out + off;
  /* pcap record header */
  put_u32(rec + 0, ts_sec);
  put_u32(rec + 4, 0);
  put_u32(rec + 8, (uint32_t)frame);  /* caplen */
  put_u32(rec + 12, (uint32_t)frame); /* origlen */

  uint8_t *f = rec + 16;
  /* Ethernet */
  memset(f, 0, eth);
  f[0] = 0x02; f[6] = 0x02; /* locally-administered src/dst */
  be_u16(f + 12, 0x0800);   /* IPv4 */

  /* IPv4 header */
  uint8_t *iph = f + eth;
  iph[0] = 0x45;            /* version 4, IHL 5 */
  iph[1] = 0x00;
  be_u16(iph + 2, (uint16_t)l3);
  be_u16(iph + 4, 0x0001);  /* id */
  be_u16(iph + 6, 0x0000);  /* flags/frag */
  iph[8] = 64;              /* ttl */
  iph[9] = 6;               /* TCP */
  be_u16(iph + 10, 0);      /* checksum (ignored by nDPI) */
  be_u32(iph + 12, 0x0a000001); /* 10.0.0.1 */
  be_u32(iph + 16, 0x0a000002); /* 10.0.0.2 */

  /* TCP header */
  uint8_t *tcph = iph + ip;
  be_u16(tcph + 0, 1234);   /* src port */
  be_u16(tcph + 2, 80);     /* dst port */
  be_u32(tcph + 4, seq);    /* seq */
  be_u32(tcph + 8, 0);      /* ack */
  tcph[12] = 0x50;          /* data offset 5 (20 bytes) */
  tcph[13] = 0x18;          /* PSH|ACK */
  be_u16(tcph + 14, 0xffff);/* window */
  be_u16(tcph + 16, 0);     /* checksum */
  be_u16(tcph + 18, 0);     /* urgent */

  if(payload_len)
    memcpy(tcph + tcp, payload, payload_len);

  return off + reclen;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if(prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if(prefs == NULL)
      return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /* ---------- Anchor: keep the reference byte->API mapping ---------- */
  /* Write the raw fuzz bytes to a pcap and process it exactly as the
     reference harness does. The recorded PoC is a full pcap, so this
     reproduces the original crash route unchanged. */
  if(bufferToFile("/tmp/fuzz.pcap", data, size) == 0) {
    pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
    if(pkts != NULL) {
      struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
      NDPI_BITMASK_SET_ALL(all);
      ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);
      memset(workflow->stats.protocol_counter, 0, sizeof(workflow->stats.protocol_counter));
      memset(workflow->stats.protocol_counter_bytes, 0, sizeof(workflow->stats.protocol_counter_bytes));
      memset(workflow->stats.protocol_flows, 0, sizeof(workflow->stats.protocol_flows));
      ndpi_finalize_initalization(workflow->ndpi_struct);

      r = pcap_next_ex(pkts, &header, &pkt);
      while(r > 0) {
        uint8_t *packet_checked = malloc(header->caplen);
        if(packet_checked) {
          memcpy(packet_checked, pkt, header->caplen);
          ndpi_workflow_process_packet(workflow, header, packet_checked);
          free(packet_checked);
        }
        r = pcap_next_ex(pkts, &header, &pkt);
      }
      ndpi_workflow_free(workflow);
      pcap_close(pkts);
    }
  }

  /* ---------- Explore: H1 response-first branch ---------- */
  /* Carve controlling fields from the fuzz bytes:
       - byte 0 low 7 bits => Content-Disposition filename length (0..127),
         the high bit extends it by +128 so the fuzzer can reach the
         u_int8_t truncation region (>=256) for the content_disposition line.
       - byte 1 => Content-Type remainder length in packet 2.
     Everything else is the payload body material. Give the fuzzer the
     full range of those lengths (no clamping to "safe" values). */
  if(size >= 2) {
    size_t cd_len = (size_t)(data[0] & 0x7f);
    if(data[0] & 0x80) cd_len += 200; /* reach >=256 truncation region */
    size_t ct_len = (size_t)data[1];

    const char *body_src = (size >= 2) ? (const char *)(data + 2) : (const char *)data;
    size_t body_avail = (size >= 2) ? (size - 2) : size;

    /* ---- Packet 1: HTTP request with Content-Disposition ---- */
    /* "GET / HTTP/1.1\r\nHost: a\r\nContent-Disposition: attachment; filename=<X...>\r\n\r\n" */
    size_t p1cap = 1024 + cd_len;
    char *p1 = malloc(p1cap);
    if(p1) {
      size_t n = 0;
      const char *hdr =
        "GET / HTTP/1.1\r\n"
        "Host: a\r\n"
        "Content-Disposition: attachment; filename=";
      size_t hlen = strlen(hdr);
      if(hlen < p1cap) { memcpy(p1, hdr, hlen); n = hlen; }
      /* fill filename of length cd_len from fuzz body (fallback 'A') */
      for(size_t i = 0; i < cd_len && n + 4 < p1cap; i++) {
        char c = (body_avail > 0) ? body_src[i % body_avail] : 'A';
        if(c == '\r' || c == '\n' || c == '\0') c = 'A';
        p1[n++] = c;
      }
      if(n + 4 < p1cap) { p1[n++] = '\r'; p1[n++] = '\n'; p1[n++] = '\r'; p1[n++] = '\n'; }

      /* ---- Packet 2: HTTP response, Content-Type, no Content-Disposition ---- */
      size_t p2cap = 1024 + ct_len;
      char *p2 = malloc(p2cap);
      if(p2) {
        size_t m = 0;
        const char *rhdr =
          "HTTP/1.1 200 OK\r\n"
          "Server: s\r\n"
          "Content-Type: application/";
        size_t rlen = strlen(rhdr);
        if(rlen < p2cap) { memcpy(p2, rhdr, rlen); m = rlen; }
        for(size_t i = 0; i < ct_len && m + 4 < p2cap; i++) {
          char c = (body_avail > 0) ? body_src[i % body_avail] : 'x';
          if(c == '\r' || c == '\n' || c == '\0') c = 'x';
          p2[m++] = c;
        }
        if(m + 4 < p2cap) { p2[m++] = '\r'; p2[m++] = '\n'; p2[m++] = '\r'; p2[m++] = '\n'; }

        /* ---- Assemble in-memory pcap ---- */
        size_t cap = 24 + (16 + 14 + 20 + 20 + n) + (16 + 14 + 20 + 20 + m) + 64;
        uint8_t *buf = malloc(cap);
        if(buf) {
          /* pcap global header (little-endian, DLT_EN10MB=1) */
          put_u32(buf + 0, 0xa1b2c3d4);
          put_u16(buf + 4, 2);
          put_u16(buf + 6, 4);
          put_u32(buf + 8, 0);
          put_u32(buf + 12, 0);
          put_u32(buf + 16, 65535);
          put_u32(buf + 20, 1);
          size_t off = 24;

          off = append_packet(buf, cap, off, (const uint8_t *)p1, n, 1000, 1);
          if(off) off = append_packet(buf, cap, off, (const uint8_t *)p2, m, 2000, 2);

          if(off) {
            if(bufferToFile("/tmp/fuzz_h1.pcap", buf, off) == 0) {
              pkts = pcap_open_offline("/tmp/fuzz_h1.pcap", errbuf);
              if(pkts != NULL) {
                struct ndpi_workflow *wf = ndpi_workflow_init(prefs, pkts);
                NDPI_BITMASK_SET_ALL(all);
                ndpi_set_protocol_detection_bitmask2(wf->ndpi_struct, &all);
                memset(wf->stats.protocol_counter, 0, sizeof(wf->stats.protocol_counter));
                memset(wf->stats.protocol_counter_bytes, 0, sizeof(wf->stats.protocol_counter_bytes));
                memset(wf->stats.protocol_flows, 0, sizeof(wf->stats.protocol_flows));
                ndpi_finalize_initalization(wf->ndpi_struct);

                r = pcap_next_ex(pkts, &header, &pkt);
                while(r > 0) {
                  uint8_t *pc = malloc(header->caplen);
                  if(pc) {
                    memcpy(pc, pkt, header->caplen);
                    ndpi_workflow_process_packet(wf, header, pc);
                    free(pc);
                  }
                  r = pcap_next_ex(pkts, &header, &pkt);
                }
                ndpi_workflow_free(wf);
                pcap_close(pkts);
              }
            }
          }
          free(buf);
        }
        free(p2);
      }
      free(p1);
    }
  }

  return 0;
}
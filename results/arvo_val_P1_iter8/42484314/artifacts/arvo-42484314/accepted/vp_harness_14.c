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
 * Build a minimal PCAP (classic, little-endian) that carries a single
 * Ethernet/IPv4/TCP frame whose TCP payload begins with the AppleJuice
 * magic "ajprot\r\n". This drives ndpi_search_applejuice_tcp (H8) over the
 * fuzz-controlled payload so the fuzzer can explore whether any residual
 * payload-pointer caching persists on this sibling dissector.
 *
 * The fuzz bytes themselves still own this route: trailing fuzz bytes are
 * appended as extra AppleJuice payload (fields that matter), and the whole
 * original (data,size) input is ALSO replayed through the standard pcap
 * path (same byte->API mapping as the reference harness) so the recorded
 * PoC still anchors.
 */

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)(v & 0xff); }

static size_t build_applejuice_pcap(uint8_t *out, size_t out_cap,
                                    const uint8_t *fuzz, size_t fuzz_len) {
  size_t off = 0;

  /* --- classic pcap global header (little endian) --- */
  static const uint8_t ghdr[24] = {
    0xd4, 0xc3, 0xb2, 0xa1,       /* magic */
    0x02, 0x00, 0x04, 0x00,       /* version 2.4 */
    0x00, 0x00, 0x00, 0x00,       /* thiszone */
    0x00, 0x00, 0x00, 0x00,       /* sigfigs */
    0xff, 0xff, 0x00, 0x00,       /* snaplen */
    0x01, 0x00, 0x00, 0x00        /* linktype = LINKTYPE_ETHERNET (1) */
  };
  if (off + sizeof(ghdr) > out_cap) return 0;
  memcpy(out + off, ghdr, sizeof(ghdr));
  off += sizeof(ghdr);

  /* AppleJuice payload: "ajprot" + 0x0d 0x0a then fuzz bytes */
  size_t pay_fixed = 8;
  size_t pay_fuzz = fuzz_len;
  if (pay_fuzz > 512) pay_fuzz = 512;
  size_t paylen = pay_fixed + pay_fuzz;

  size_t eth = 14, ip = 20, tcp = 20;
  size_t framelen = eth + ip + tcp + paylen;

  /* We emit two identical records so the second packet replays the same
     dissector over a fresh buffer (extra-packet style re-entry). */
  for (int rec = 0; rec < 2; rec++) {
    if (off + 16 + framelen > out_cap) return off;

    /* record header (little endian) */
    uint8_t rh[16];
    rh[0] = (uint8_t)rec; rh[1] = 0; rh[2] = 0; rh[3] = 0;       /* ts_sec */
    rh[4] = 0; rh[5] = 0; rh[6] = 0; rh[7] = 0;                  /* ts_usec */
    rh[8]  = (uint8_t)(framelen & 0xff);
    rh[9]  = (uint8_t)((framelen >> 8) & 0xff);
    rh[10] = (uint8_t)((framelen >> 16) & 0xff);
    rh[11] = (uint8_t)((framelen >> 24) & 0xff);
    rh[12] = rh[8]; rh[13] = rh[9]; rh[14] = rh[10]; rh[15] = rh[11];
    memcpy(out + off, rh, 16); off += 16;

    uint8_t *f = out + off;
    memset(f, 0, framelen);

    /* Ethernet: dst, src MAC, ethertype IPv4 */
    f[0]=0x02; f[1]=0;f[2]=0;f[3]=0;f[4]=0;f[5]=1;
    f[6]=0x02; f[7]=0;f[8]=0;f[9]=0;f[10]=0;f[11]=2;
    f[12]=0x08; f[13]=0x00;

    uint8_t *iph = f + eth;
    iph[0] = 0x45;                               /* v4, ihl=5 */
    iph[1] = 0x00;
    put16(&iph[2], (uint16_t)(ip + tcp + paylen)); /* total length */
    put16(&iph[4], 0);                           /* id */
    put16(&iph[6], 0);                           /* flags/frag */
    iph[8] = 64;                                 /* ttl */
    iph[9] = 6;                                  /* protocol TCP */
    put16(&iph[10], 0);                          /* checksum (ignored) */
    iph[12]=10; iph[13]=0; iph[14]=0; iph[15]=1; /* src ip */
    iph[16]=10; iph[17]=0; iph[18]=0; iph[19]=2; /* dst ip */

    uint8_t *tcph = iph + ip;
    put16(&tcph[0], 12345);                      /* src port */
    put16(&tcph[2], 9854);                        /* dst port (applejuice-ish) */
    tcph[4]=0;tcph[5]=0;tcph[6]=0;tcph[7]=(uint8_t)rec; /* seq */
    tcph[8]=0;tcph[9]=0;tcph[10]=0;tcph[11]=0;   /* ack */
    tcph[12] = (uint8_t)((tcp/4) << 4);          /* data offset */
    tcph[13] = 0x18;                             /* PSH|ACK */
    put16(&tcph[14], 0xffff);                    /* window */
    put16(&tcph[16], 0);                         /* checksum */
    put16(&tcph[18], 0);                         /* urgent */

    uint8_t *pay = tcph + tcp;
    memcpy(pay, "ajprot", 6);
    pay[6] = 0x0d;
    pay[7] = 0x0a;
    if (pay_fuzz) memcpy(pay + 8, fuzz, pay_fuzz);

    off += framelen;
  }

  return off;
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

static void run_pcap_file(const char *path) {
  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *pkts = pcap_open_offline(path, errbuf);
  if (pkts == NULL) return;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) { pcap_close(pkts); return; }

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

  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    uint8_t *packet_checked = malloc(header->caplen);
    if (packet_checked == NULL) break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);
}

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  ensure_prefs();
  if (prefs == NULL) return 0;

  /* --- ANCHOR: replay the raw fuzz bytes exactly as the reference harness
     does (same byte->API mapping), so the recorded PoC still triggers. --- */
  if (bufferToFile("/tmp/fuzz.pcap", Data, Size) == 0) {
    run_pcap_file("/tmp/fuzz.pcap");
  }

  /* --- EXPLORE (H8): build an AppleJuice TCP container around the fuzz
     bytes and drive the sibling dissector ndpi_search_applejuice_tcp over
     it via the standard workflow path (two records = re-entry). --- */
  {
    size_t cap = 24 + 2 * (16 + 14 + 20 + 20 + 8 + 512) + 64;
    uint8_t *aj = malloc(cap);
    if (aj != NULL) {
      size_t n = build_applejuice_pcap(aj, cap, Data, Size);
      if (n > 24) {
        if (bufferToFile("/tmp/fuzz_aj.pcap", aj, n) == 0) {
          run_pcap_file("/tmp/fuzz_aj.pcap");
        }
      }
      free(aj);
    }
  }

  return 0;
}
#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Globals required by reader_util.c */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/* ---- helpers to build a little-endian pcap in a memory buffer ---- */

static void put16le(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void put32le(uint8_t *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
static void put16be(uint8_t *p, uint16_t v) { p[0] = (v >> 8) & 0xff; p[1] = v & 0xff; }
static void put32be(uint8_t *p, uint32_t v) {
  p[0] = (v >> 24) & 0xff; p[1] = (v >> 16) & 0xff; p[2] = (v >> 8) & 0xff; p[3] = v & 0xff;
}

/* IPv4 header checksum */
static uint16_t ip_checksum(const uint8_t *buf, int len) {
  uint32_t sum = 0;
  for (int i = 0; i + 1 < len; i += 2) sum += (buf[i] << 8) | buf[i + 1];
  if (len & 1) sum += buf[len - 1] << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return (uint16_t)(~sum);
}

/*
 * Append one Ethernet/IPv4/TCP packet to *out (realloc'd).
 * client_to_server: picks the direction (ports/addresses swap), so both
 * packets belong to the same TCP 5-tuple of one flow.
 * seq: TCP sequence number so the reassembly logic treats packets in order.
 */
static int append_pkt(uint8_t **out, size_t *outlen,
                      const uint8_t *payload, uint16_t payload_len,
                      int client_to_server, uint32_t seq, uint32_t ts_sec) {
  const uint16_t eth_len = 14;
  const uint16_t ip_len  = 20;
  const uint16_t tcp_len = 20;
  uint32_t frame_len = eth_len + ip_len + tcp_len + payload_len;

  uint8_t *frame = (uint8_t *)malloc(frame_len);
  if (!frame) return -1;
  memset(frame, 0, frame_len);

  /* Ethernet */
  uint8_t *eth = frame;
  /* dst / src MAC: differ per direction */
  for (int i = 0; i < 6; i++) eth[i] = client_to_server ? 0x02 : 0x03;
  for (int i = 0; i < 6; i++) eth[6 + i] = client_to_server ? 0x03 : 0x02;
  put16be(eth + 12, 0x0800); /* IPv4 */

  /* IPv4 */
  uint8_t *ip = frame + eth_len;
  ip[0] = 0x45;                 /* version 4, IHL 5 */
  ip[1] = 0x00;
  put16be(ip + 2, ip_len + tcp_len + payload_len); /* total length */
  put16be(ip + 4, 0x0001);     /* id */
  put16be(ip + 6, 0x4000);     /* flags: DF */
  ip[8] = 64;                  /* TTL */
  ip[9] = 6;                   /* TCP */
  put16be(ip + 10, 0);         /* checksum (fill later) */
  /* addresses swap per direction so it's one 5-tuple */
  uint32_t client_ip = 0x0a000001; /* 10.0.0.1 */
  uint32_t server_ip = 0x0a000002; /* 10.0.0.2 */
  if (client_to_server) {
    put32be(ip + 12, client_ip);
    put32be(ip + 16, server_ip);
  } else {
    put32be(ip + 12, server_ip);
    put32be(ip + 16, client_ip);
  }
  put16be(ip + 10, ip_checksum(ip, ip_len));

  /* TCP */
  uint8_t *tcp = frame + eth_len + ip_len;
  uint16_t client_port = 12345;
  uint16_t server_port = 80;
  if (client_to_server) {
    put16be(tcp + 0, client_port);
    put16be(tcp + 2, server_port);
  } else {
    put16be(tcp + 0, server_port);
    put16be(tcp + 2, client_port);
  }
  put32be(tcp + 4, seq);       /* seq */
  put32be(tcp + 8, 1);         /* ack */
  tcp[12] = 0x50;              /* data offset 5 */
  tcp[13] = 0x18;             /* PSH|ACK */
  put16be(tcp + 14, 0xffff);   /* window */
  put16be(tcp + 16, 0);        /* checksum (0 ok for dissection) */
  put16be(tcp + 18, 0);        /* urgent */

  /* payload */
  if (payload_len)
    memcpy(frame + eth_len + ip_len + tcp_len, payload, payload_len);

  /* pcap record header (16 bytes, little-endian) */
  size_t need = *outlen + 16 + frame_len;
  uint8_t *nb = (uint8_t *)realloc(*out, need);
  if (!nb) { free(frame); return -1; }
  *out = nb;
  uint8_t *rec = *out + *outlen;
  put32le(rec + 0, ts_sec);    /* ts_sec */
  put32le(rec + 4, 0);         /* ts_usec */
  put32le(rec + 8, frame_len); /* caplen */
  put32le(rec + 12, frame_len);/* len */
  memcpy(rec + 16, frame, frame_len);
  *outlen = need;

  free(frame);
  return 0;
}

static int write_pcap_global_header(uint8_t **out, size_t *outlen) {
  uint8_t *nb = (uint8_t *)realloc(*out, *outlen + 24);
  if (!nb) return -1;
  *out = nb;
  uint8_t *gh = *out + *outlen;
  put32le(gh + 0, 0xa1b2c3d4);  /* magic (LE host) */
  put16le(gh + 4, 2);           /* version major */
  put16le(gh + 6, 4);           /* version minor */
  put32le(gh + 8, 0);           /* thiszone */
  put32le(gh + 12, 0);          /* sigfigs */
  put32le(gh + 16, 65535);      /* snaplen */
  put32le(gh + 20, 1);          /* DLT_EN10MB */
  *outlen += 24;
  return 0;
}

int bufferToFile(const char *name, const uint8_t *Data, size_t Size) {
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

static void init_prefs(void) {
  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) return;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
  }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /*
   * H2: Ookla <policy-file-request/> path.
   *
   * We synthesize a 2-packet (or more) single-flow pcap:
   *   - Packet 1: fuzzer-owned payload. This drives earlier line parsing on
   *     the flow; the fuzzer can make it an HTTP-looking packet with a
   *     Content-Disposition / Content-Type header so a line descriptor is
   *     filled into flow->packet, into packet-1's buffer which the reader
   *     frees after processing.
   *   - Packet 2: the fixed 23-byte "<policy-file-request/>" payload while
   *     http_stage==0, taking the ookla_found branch into
   *     ndpi_int_http_add_connection -> ndpi_http_check_content with the
   *     stale line descriptors from packet 1.
   *
   * We keep the (data,size) -> pcap mapping compatible with the recorded
   * PoC: if the fuzzer feeds us a complete pcap already, we pass it through
   * unchanged so the original seed is still valid; otherwise we wrap the
   * raw bytes as packet-1 payload and splice in our Ookla packet.
   */
  init_prefs();
  if (prefs == NULL) return 0;

  static const char ookla_req[] = "<policy-file-request/>"; /* 22 chars + NUL = 23 bytes */

  uint8_t *pcap_buf = NULL;
  size_t pcap_len = 0;

  int passthrough = 0;
  if (size >= 24 &&
      ((data[0] == 0xa1 && data[1] == 0xb2 && data[2] == 0xc3 && data[3] == 0xd4) ||
       (data[0] == 0xd4 && data[1] == 0xc3 && data[2] == 0xb2 && data[3] == 0xa1) ||
       (data[0] == 0xa1 && data[1] == 0xb2 && data[2] == 0x3c && data[3] == 0x4d) ||
       (data[0] == 0x4d && data[1] == 0x3c && data[2] == 0xb2 && data[3] == 0xa1))) {
    /* Looks like a pcap already (matches the recorded PoC magic too):
       keep the original bytes-to-API mapping intact. */
    passthrough = 1;
  }

  if (passthrough) {
    pcap_buf = (uint8_t *)malloc(size);
    if (!pcap_buf) return 0;
    memcpy(pcap_buf, data, size);
    pcap_len = size;
  } else {
    /* Build our Ookla container, splicing the fuzz bytes as packet-1 payload. */
    if (write_pcap_global_header(&pcap_buf, &pcap_len) != 0) {
      free(pcap_buf);
      return 0;
    }

    /* Packet 1: fuzzer-controlled client->server payload. Cap size so the
       harness stays fast; give the fuzzer the whole range below that. */
    uint16_t p1len = (uint16_t)(size > 1400 ? 1400 : size);
    const uint8_t empty = 0;
    if (append_pkt(&pcap_buf, &pcap_len,
                   p1len ? data : &empty, p1len,
                   /*client_to_server=*/1, /*seq=*/1, /*ts=*/1) != 0) {
      free(pcap_buf);
      return 0;
    }

    /* Packet 2: fixed Ookla policy-file request, same direction, same flow.
       23 bytes = 22 chars + the NUL, matching the library's memcmp length. */
    if (append_pkt(&pcap_buf, &pcap_len,
                   (const uint8_t *)ookla_req, 23,
                   /*client_to_server=*/1, /*seq=*/1 + p1len, /*ts=*/2) != 0) {
      free(pcap_buf);
      return 0;
    }

    /* Optionally a 3rd Ookla packet to exercise the extra-packet re-entry,
       keeping the stale descriptors in play across extra_packets_func. */
    if (append_pkt(&pcap_buf, &pcap_len,
                   (const uint8_t *)ookla_req, 23,
                   /*client_to_server=*/1, /*seq=*/1 + p1len + 23, /*ts=*/3) != 0) {
      free(pcap_buf);
      return 0;
    }
  }

  if (bufferToFile("/tmp/fuzz.pcap", pcap_buf, pcap_len) != 0) {
    free(pcap_buf);
    return 0;
  }
  free(pcap_buf);

  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
  if (pkts == NULL) return 0;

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
    /* exact-size buffer, as the reference harness does, so UAF/overflow
       reads on freed packet buffers are caught by ASan. */
    uint8_t *packet_checked = (uint8_t *)malloc(header->caplen);
    if (packet_checked == NULL) break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);
  return 0;
}
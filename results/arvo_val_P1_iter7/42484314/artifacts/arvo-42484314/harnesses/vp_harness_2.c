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

/* Run a pcap file (already on disk) through the full ndpi workflow,
   exactly like the reference harness, so the recorded PoC still crashes. */
static void run_pcap_file(const char *path) {
  pcap_t * pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  pkts = pcap_open_offline(path, errbuf);
  if (pkts == NULL)
    return;

  struct ndpi_workflow * workflow = ndpi_workflow_init(prefs, pkts);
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

/* ---- Variant builder for H2 ---------------------------------------------
   Construct, in memory, a tiny pcap (DLT_EN10MB, little-endian global
   header) holding ONE IPv4/TCP packet whose HTTP GET request carries a
   Content-Type header plus an over-long Content-Disposition header.
   The length and tail bytes of the Content-Disposition value are owned by
   the fuzzer, so content_disposition_line.len can exceed 255 (the u_int8_t
   truncation / wrong-offset strncmp path inside ndpi_http_check_content).  */

static void put_u32le(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xff);
  p[1] = (uint8_t)((v >> 8) & 0xff);
  p[2] = (uint8_t)((v >> 16) & 0xff);
  p[3] = (uint8_t)((v >> 24) & 0xff);
}
static void put_u16le(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xff);
  p[1] = (uint8_t)((v >> 8) & 0xff);
}
static void put_u16be(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)((v >> 8) & 0xff);
  p[1] = (uint8_t)(v & 0xff);
}

static uint16_t ip_checksum(const uint8_t *buf, size_t len) {
  uint32_t sum = 0;
  size_t i;
  for (i = 0; i + 1 < len; i += 2)
    sum += (uint32_t)((buf[i] << 8) | buf[i + 1]);
  if (i < len)
    sum += (uint32_t)(buf[i] << 8);
  while (sum >> 16)
    sum = (sum & 0xffff) + (sum >> 16);
  return (uint16_t)(~sum & 0xffff);
}

static void build_and_run_variant(const uint8_t *tail, size_t tail_len,
                                  uint16_t disp_len) {
  static const char *prefix =
    "GET /x HTTP/1.1\r\n"
    "Host: a\r\n"
    "Content-Type: application/octet-stream\r\n"
    "Content-Disposition: ";

  size_t prefix_len = strlen(prefix);

  /* Clamp how many tail bytes we actually copy into the disposition value
     to the fuzzer-chosen disp_len, but do NOT clamp disp_len itself into a
     "safe" range -- that's the controlled field. We fill with the tail,
     repeating/padding so the on-wire line can be longer than the raw tail. */
  size_t disp_value_len = disp_len;
  /* keep packet size bounded for speed */
  if (disp_value_len > 4096)
    disp_value_len = 4096;

  /* HTTP payload = prefix + disposition value + CRLFCRLF */
  size_t payload_len = prefix_len + disp_value_len + 4;
  uint8_t *payload = malloc(payload_len);
  if (payload == NULL)
    return;

  memcpy(payload, prefix, prefix_len);
  {
    size_t i;
    for (i = 0; i < disp_value_len; i++) {
      uint8_t b;
      if (tail_len > 0)
        b = tail[i % tail_len];
      else
        b = (uint8_t)('A' + (i % 26));
      /* avoid embedding line terminators that would truncate the header */
      if (b == '\r' || b == '\n' || b == '\0')
        b = 'A';
      payload[prefix_len + i] = b;
    }
  }
  payload[prefix_len + disp_value_len + 0] = '\r';
  payload[prefix_len + disp_value_len + 1] = '\n';
  payload[prefix_len + disp_value_len + 2] = '\r';
  payload[prefix_len + disp_value_len + 3] = '\n';

  /* Ethernet(14) + IPv4(20) + TCP(20) + payload */
  size_t eth_len = 14;
  size_t ip_hdr_len = 20;
  size_t tcp_hdr_len = 20;
  size_t l3_len = ip_hdr_len + tcp_hdr_len + payload_len;
  size_t frame_len = eth_len + l3_len;

  if (l3_len > 0xffff) {
    free(payload);
    return;
  }

  uint8_t *frame = malloc(frame_len);
  if (frame == NULL) {
    free(payload);
    return;
  }
  memset(frame, 0, frame_len);

  /* Ethernet header: dst, src MAC, ethertype IPv4 */
  frame[0] = 0x02; frame[1] = 0; frame[2] = 0; frame[3] = 0; frame[4] = 0; frame[5] = 0x01;
  frame[6] = 0x02; frame[7] = 0; frame[8] = 0; frame[9] = 0; frame[10] = 0; frame[11] = 0x02;
  put_u16be(&frame[12], 0x0800);

  /* IPv4 header */
  uint8_t *ip = frame + eth_len;
  ip[0] = 0x45;                 /* version 4, IHL 5 */
  ip[1] = 0x00;                 /* DSCP/ECN */
  put_u16be(&ip[2], (uint16_t)l3_len);  /* total length */
  put_u16be(&ip[4], 0x0001);    /* id */
  put_u16be(&ip[6], 0x0000);    /* flags/frag */
  ip[8] = 64;                   /* TTL */
  ip[9] = 6;                    /* protocol TCP */
  put_u16be(&ip[10], 0x0000);   /* checksum (fill later) */
  /* src 10.0.0.1 */
  ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 1;
  /* dst 10.0.0.2 */
  ip[16] = 10; ip[17] = 0; ip[18] = 0; ip[19] = 2;
  put_u16be(&ip[10], ip_checksum(ip, ip_hdr_len));

  /* TCP header */
  uint8_t *tcp = ip + ip_hdr_len;
  put_u16be(&tcp[0], 12345);    /* src port */
  put_u16be(&tcp[2], 80);       /* dst port */
  put_u32le(&tcp[4], 1000);     /* seq (endian not critical for dissection) */
  put_u32le(&tcp[8], 0);        /* ack */
  tcp[12] = (uint8_t)((tcp_hdr_len / 4) << 4); /* data offset */
  tcp[13] = 0x18;               /* PSH|ACK */
  put_u16be(&tcp[14], 0xffff);  /* window */
  put_u16be(&tcp[16], 0x0000);  /* checksum (ignored by dissector) */
  put_u16be(&tcp[18], 0x0000);  /* urgent */

  /* payload */
  memcpy(tcp + tcp_hdr_len, payload, payload_len);
  free(payload);

  /* Build pcap file bytes: 24-byte global header + 16-byte record header */
  size_t pcap_len = 24 + 16 + frame_len;
  uint8_t *pcapbuf = malloc(pcap_len);
  if (pcapbuf == NULL) {
    free(frame);
    return;
  }

  /* global header (little-endian magic a1b2c3d4) */
  put_u32le(&pcapbuf[0], 0xa1b2c3d4);
  put_u16le(&pcapbuf[4], 2);     /* version major */
  put_u16le(&pcapbuf[6], 4);     /* version minor */
  put_u32le(&pcapbuf[8], 0);     /* thiszone */
  put_u32le(&pcapbuf[12], 0);    /* sigfigs */
  put_u32le(&pcapbuf[16], 65535);/* snaplen */
  put_u32le(&pcapbuf[20], 1);    /* DLT_EN10MB */

  /* record header */
  put_u32le(&pcapbuf[24], 1);                 /* ts_sec */
  put_u32le(&pcapbuf[28], 0);                 /* ts_usec */
  put_u32le(&pcapbuf[32], (uint32_t)frame_len); /* incl_len */
  put_u32le(&pcapbuf[36], (uint32_t)frame_len); /* orig_len */

  memcpy(&pcapbuf[40], frame, frame_len);
  free(frame);

  if (bufferToFile("/tmp/fuzz_variant.pcap", pcapbuf, pcap_len) == 0) {
    run_pcap_file("/tmp/fuzz_variant.pcap");
  }
  free(pcapbuf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ensure_prefs();
  if (prefs == NULL)
    return 0;

  /* ---- ANCHOR ----------------------------------------------------------
     Feed the raw (data, size) to the library exactly as the reference
     harness does: treat it as a pcap file and run every packet through
     ndpi_workflow_process_packet. The recorded PoC therefore still drives
     the original crash path (stale content_disposition_line over the
     extra-packet re-entry). */
  if (bufferToFile("/tmp/fuzz.pcap", data, size) == 0) {
    run_pcap_file("/tmp/fuzz.pcap");
  }

  /* ---- EXPLORE (H2) ----------------------------------------------------
     Build a synthetic HTTP GET whose Content-Disposition value length is
     carved from the fuzz bytes (first two bytes -> disp_len, 16-bit, NOT
     clamped into a safe sub-256 range), with the tail bytes supplying the
     value content. This drives ndpi_http_check_content's attachment path
     where attachment_len/filename_len are u_int8_t and lengths >= 256 wrap,
     making the strncmp offset wrong even on a fresh in-packet pointer. */
  if (size >= 2) {
    uint16_t disp_len = (uint16_t)((data[0] << 8) | data[1]);
    const uint8_t *tail = data + 2;
    size_t tail_len = size - 2;
    build_and_run_variant(tail, tail_len, disp_len);
  }

  return 0;
}
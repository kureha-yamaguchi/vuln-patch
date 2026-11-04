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

/* ---- minimal pcap/ethernet/ipv4/tcp builders (little-endian pcap) ---- */

static void le32(uint8_t *p, uint32_t v) {
  p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff;
}
static void be16(uint8_t *p, uint16_t v) { p[0]=(v>>8)&0xff; p[1]=v&0xff; }
static void be32(uint8_t *p, uint32_t v) {
  p[0]=(v>>24)&0xff; p[1]=(v>>16)&0xff; p[2]=(v>>8)&0xff; p[3]=v&0xff;
}

static uint16_t ip_checksum(const uint8_t *buf, int len) {
  uint32_t sum = 0;
  for (int i = 0; i + 1 < len; i += 2)
    sum += (buf[i] << 8) | buf[i+1];
  if (len & 1) sum += buf[len-1] << 8;
  while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
  return (uint16_t)(~sum);
}

/* append a full ethernet+ip+tcp frame (one pcap record) to *out */
static void append_frame(uint8_t **out, size_t *outlen,
                         const uint8_t *payload, size_t payload_len,
                         uint32_t ts_sec, uint32_t ts_usec,
                         uint16_t sport, uint16_t dport,
                         uint32_t seq, int client_to_server) {
  /* ethernet(14) + ip(20) + tcp(20) + payload */
  size_t l4 = 20 + payload_len;
  size_t l3 = 20 + l4;
  size_t frame_len = 14 + l3;

  uint8_t *frame = (uint8_t *)calloc(1, frame_len);
  if (!frame) return;

  /* ethernet */
  uint8_t dmac[6] = {0x00,0x11,0x22,0x33,0x44,0x55};
  uint8_t smac[6] = {0x66,0x77,0x88,0x99,0xaa,0xbb};
  if (!client_to_server) {
    memcpy(frame, smac, 6);
    memcpy(frame+6, dmac, 6);
  } else {
    memcpy(frame, dmac, 6);
    memcpy(frame+6, smac, 6);
  }
  be16(frame+12, 0x0800); /* IPv4 */

  /* ip header at offset 14 */
  uint8_t *ip = frame + 14;
  ip[0] = 0x45;                  /* v4, ihl 5 */
  ip[1] = 0x00;
  be16(ip+2, (uint16_t)l3);      /* total length */
  be16(ip+4, 0x0001);            /* id */
  be16(ip+6, 0x4000);            /* flags DF */
  ip[8] = 64;                    /* ttl */
  ip[9] = 6;                     /* TCP */
  be16(ip+10, 0);                /* checksum (fill later) */
  if (client_to_server) {
    be32(ip+12, 0x0a000001);     /* src 10.0.0.1 */
    be32(ip+16, 0x0a000002);     /* dst 10.0.0.2 */
  } else {
    be32(ip+12, 0x0a000002);
    be32(ip+16, 0x0a000001);
  }
  be16(ip+10, ip_checksum(ip, 20));

  /* tcp header at offset 34 */
  uint8_t *tcp = ip + 20;
  if (client_to_server) {
    be16(tcp+0, sport);
    be16(tcp+2, dport);
  } else {
    be16(tcp+0, dport);
    be16(tcp+2, sport);
  }
  be32(tcp+4, seq);              /* seq */
  be32(tcp+8, 0x00000001);       /* ack */
  tcp[12] = 0x50;                /* data offset 5 */
  tcp[13] = 0x18;                /* PSH+ACK */
  be16(tcp+14, 0xffff);          /* window */
  be16(tcp+16, 0);               /* checksum (left 0) */
  be16(tcp+18, 0);               /* urg ptr */

  if (payload_len)
    memcpy(tcp + 20, payload, payload_len);

  /* pcap record header (16 bytes) */
  uint8_t rec[16];
  le32(rec+0, ts_sec);
  le32(rec+4, ts_usec);
  le32(rec+8, (uint32_t)frame_len);  /* caplen */
  le32(rec+12,(uint32_t)frame_len);  /* origlen */

  size_t add = 16 + frame_len;
  uint8_t *grown = (uint8_t *)realloc(*out, *outlen + add);
  if (!grown) { free(frame); return; }
  *out = grown;
  memcpy(*out + *outlen, rec, 16);
  memcpy(*out + *outlen + 16, frame, frame_len);
  *outlen += add;

  free(frame);
}

static int bufferToFile(const char *name, const uint8_t *Data, size_t Size) {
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

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /*
   * H2: Ookla policy-file request path.
   *
   * Packet 1 (client->server): an HTTP request whose headers include a
   *   Content-Disposition line (built from the fuzzer bytes).  This seeds
   *   flow->packet.content_disposition_line with a ptr/len that will later
   *   be stale.
   * Packet 2 (client->server, same 5-tuple, http_stage still 0): the fixed
   *   23-byte "<policy-file-request/>" payload, which drives
   *   ndpi_check_http_tcp -> ookla_found -> ndpi_int_http_add_connection ->
   *   ndpi_http_check_content without a fresh parse of the current packet's
   *   lines.
   *
   * The fuzzer owns packet 1's payload fully (that is where the stale
   * descriptor is carved); packet 2 is fixed to the Ookla trigger.
   */

  /* We need some bytes for the request payload; small minimum. */
  if (size < 1) return 0;

  /* Build packet 1 payload: a GET request + Content-Type + Content-Disposition,
     then splice fuzzer bytes into the Content-Disposition value so its length
     and contents are attacker-controlled (crossing the
     sizeof("attachment; filename") + ATTACHMENT_LEN threshold reachable). */

  const char *req_head =
    "GET / HTTP/1.1\r\n"
    "Host: ookla.example.com\r\n"
    "User-Agent: fuzz\r\n"
    "Content-Type: application/octet-stream\r\n"
    "Content-Disposition: attachment; filename=\"";

  const char *req_tail = "\"\r\n\r\n";

  size_t head_len = strlen(req_head);
  size_t tail_len = strlen(req_tail);

  /* cap fuzzer-derived filename to keep per-input work small */
  size_t fname_len = size;
  if (fname_len > 512) fname_len = 512;

  size_t p1_len = head_len + fname_len + tail_len;
  uint8_t *p1 = (uint8_t *)malloc(p1_len);
  if (!p1) return 0;
  memcpy(p1, req_head, head_len);
  for (size_t i = 0; i < fname_len; i++) {
    uint8_t c = data[i];
    /* avoid injecting CR/LF/NUL into the header value so the line stays
       one line and the descriptor keeps a long len */
    if (c == '\r' || c == '\n' || c == '\0') c = 'A';
    p1[head_len + i] = c;
  }
  memcpy(p1 + head_len + fname_len, req_tail, tail_len);

  /* packet 2: fixed Ookla policy-file request, exactly 23 bytes
     (memcmp compares 23 bytes of "<policy-file-request/>") */
  static const char ookla[23] = "<policy-file-request/>";
  size_t p2_len = 23;

  /* assemble pcap: global header + 2 records on the same 5-tuple */
  uint8_t *out = NULL;
  size_t outlen = 0;

  uint8_t gh[24];
  le32(gh+0, 0xa1b2c3d4);   /* magic */
  gh[4]=0x02; gh[5]=0x00;   /* version major 2 */
  gh[6]=0x04; gh[7]=0x00;   /* version minor 4 */
  le32(gh+8, 0);            /* thiszone */
  le32(gh+12, 0);           /* sigfigs */
  le32(gh+16, 65535);       /* snaplen */
  le32(gh+20, 1);           /* linktype DLT_EN10MB */

  out = (uint8_t *)malloc(24);
  if (!out) { free(p1); return 0; }
  memcpy(out, gh, 24);
  outlen = 24;

  uint16_t sport = 49152;
  uint16_t dport = 8080; /* Ookla-ish */

  append_frame(&out, &outlen, p1, p1_len, 1, 0, sport, dport, 1000, 1);
  append_frame(&out, &outlen, (const uint8_t *)ookla, p2_len, 2, 0,
               sport, dport, 1000 + (uint32_t)p1_len, 1);

  free(p1);

  if (bufferToFile("/tmp/fuzz.pcap", out, outlen) != 0) {
    free(out);
    return 0;
  }
  free(out);

  pcap_t *pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
  if (pkts == NULL) return 0;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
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
    if (!packet_checked) break;
    memcpy(packet_checked, pkt, header->caplen);
    ndpi_workflow_process_packet(workflow, header, packet_checked);
    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);

  return 0;
}
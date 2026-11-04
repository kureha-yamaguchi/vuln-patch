#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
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

/* --- Minimal pcap container builder (H3 scaffold) --- */

/* pcap global header (little endian), DLT_EN10MB (1) */
static const uint8_t pcap_global_hdr[24] = {
  0xd4, 0xc3, 0xb2, 0xa1, /* magic */
  0x02, 0x00, 0x04, 0x00, /* version 2.4 */
  0x00, 0x00, 0x00, 0x00, /* thiszone */
  0x00, 0x00, 0x00, 0x00, /* sigfigs */
  0xff, 0xff, 0x00, 0x00, /* snaplen */
  0x01, 0x00, 0x00, 0x00  /* network = DLT_EN10MB */
};

static void put_le32(uint8_t *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}
static void put_be16(uint8_t *p, uint16_t v) {
  p[0] = (v >> 8) & 0xff; p[1] = v & 0xff;
}

/* IPv4 checksum */
static uint16_t ipcsum(const uint8_t *buf, int len) {
  uint32_t sum = 0;
  for (int i = 0; i + 1 < len; i += 2)
    sum += (buf[i] << 8) | buf[i + 1];
  if (len & 1)
    sum += buf[len - 1] << 8;
  while (sum >> 16)
    sum = (sum & 0xffff) + (sum >> 16);
  return (uint16_t)~sum;
}

/*
 * Append one Ethernet/IPv4/TCP frame carrying `payload` to `out` at offset *off.
 * Same 5-tuple is used for all frames so they belong to one flow.
 * `seq` is the TCP sequence number; `dir` chooses src/dst swap (0 = client->server).
 * Returns bytes written, or -1 on overflow.
 */
static int append_tcp_frame(uint8_t *out, size_t cap, size_t *off,
                            const uint8_t *payload, uint16_t payload_len,
                            uint32_t seq, int dir, uint32_t ts) {
  const int eth_len = 14;
  const int ip_len_hdr = 20;
  const int tcp_len_hdr = 20;
  int frame_len = eth_len + ip_len_hdr + tcp_len_hdr + payload_len;

  if (*off + 16 + frame_len > cap)
    return -1;

  uint8_t *rec = out + *off;

  /* pcap record header */
  put_le32(rec + 0, ts);          /* ts_sec */
  put_le32(rec + 4, 0);           /* ts_usec */
  put_le32(rec + 8, frame_len);   /* caplen */
  put_le32(rec + 12, frame_len);  /* len */
  uint8_t *f = rec + 16;

  /* Ethernet */
  memset(f, 0, 6);                /* dst mac */
  f[6] = 0x02; f[7] = 0; f[8] = 0; f[9] = 0; f[10] = 0; f[11] = 0x01; /* src mac */
  put_be16(f + 12, 0x0800);      /* EtherType IPv4 */

  uint8_t *ip = f + eth_len;
  int tot = ip_len_hdr + tcp_len_hdr + payload_len;
  ip[0] = 0x45;                  /* version 4, ihl 5 */
  ip[1] = 0x00;
  put_be16(ip + 2, tot);         /* total length */
  put_be16(ip + 4, 0x0000);      /* id */
  put_be16(ip + 6, 0x4000);      /* flags DF */
  ip[8] = 64;                    /* ttl */
  ip[9] = 6;                     /* proto TCP */
  put_be16(ip + 10, 0);          /* checksum (fill below) */
  if (dir == 0) {
    ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 1;   /* src */
    ip[16] = 10; ip[17] = 0; ip[18] = 0; ip[19] = 2;   /* dst */
  } else {
    ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 2;
    ip[16] = 10; ip[17] = 0; ip[18] = 0; ip[19] = 1;
  }
  put_be16(ip + 10, ipcsum(ip, ip_len_hdr));

  uint8_t *tcp = ip + ip_len_hdr;
  if (dir == 0) {
    put_be16(tcp + 0, 12345);    /* src port */
    put_be16(tcp + 2, 80);       /* dst port */
  } else {
    put_be16(tcp + 0, 80);
    put_be16(tcp + 2, 12345);
  }
  put_le32(tcp + 4, 0); put_be16(tcp + 4, (uint16_t)(seq >> 16)); put_be16(tcp + 6, (uint16_t)(seq & 0xffff));
  put_be16(tcp + 8, 0); put_be16(tcp + 10, 1);  /* ack */
  tcp[12] = 0x50;              /* data offset 5 */
  tcp[13] = 0x18;             /* PSH|ACK */
  put_be16(tcp + 14, 0xffff); /* window */
  put_be16(tcp + 16, 0);      /* checksum (not verified by reader) */
  put_be16(tcp + 18, 0);      /* urgptr */

  if (payload_len)
    memcpy(tcp + tcp_len_hdr, payload, payload_len);

  *off += 16 + frame_len;
  return frame_len;
}

/*
 * Build a synthetic 2-packet HTTP flow pcap exercising H3:
 *   packet 1: HTTP response with MANY distinct header lines (incl. Content-Disposition)
 *   packet 2: a minimal HTTP request on the SAME flow carrying none of those headers
 * The fuzzer owns the header names/values spliced from `data`.
 */
static size_t build_h3_pcap(uint8_t *out, size_t cap,
                            const uint8_t *data, size_t size) {
  size_t off = 0;
  if (cap < sizeof(pcap_global_hdr))
    return 0;
  memcpy(out, pcap_global_hdr, sizeof(pcap_global_hdr));
  off = sizeof(pcap_global_hdr);

  /* Carve a small "flavor" byte and a payload blob from the fuzz input. */
  uint8_t flavor = (size > 0) ? data[0] : 0;
  const uint8_t *blob = (size > 1) ? data + 1 : (const uint8_t *)"";
  size_t bloblen = (size > 1) ? size - 1 : 0;
  if (bloblen > 180) bloblen = 180;

  /* ---- Packet 1: HTTP response rich in headers ---- */
  char p1[1024];
  int n1 = 0;
  n1 += snprintf(p1 + n1, sizeof(p1) - n1,
                 "HTTP/1.1 200 OK\r\n"
                 "Server: synthetic/%u\r\n"
                 "Content-Type: application/octet-stream\r\n"
                 "Authorization: Bearer %.*s\r\n"
                 "User-Agent: fuzz-agent\r\n"
                 "Accept: */*\r\n"
                 "Cookie: id=%.*s\r\n"
                 "Origin: http://example.test\r\n"
                 "Content-Disposition: attachment; filename=",
                 (unsigned)flavor,
                 (int)(bloblen > 20 ? 20 : bloblen), blob,
                 (int)(bloblen > 20 ? 20 : bloblen), blob);
  /* Append a controlled filename (must exceed sizeof("attachment; filename")+ATTACHMENT_LEN
     to reach the strncmp path on the vulnerable read site). */
  if (n1 < (int)sizeof(p1) - 1) {
    int room = (int)sizeof(p1) - 1 - n1;
    int fnlen = (int)bloblen;
    if (fnlen > room - 16) fnlen = room - 16;
    if (fnlen < 0) fnlen = 0;
    n1 += snprintf(p1 + n1, sizeof(p1) - n1, "verylongfilename");
    if (fnlen > 0 && n1 < (int)sizeof(p1) - 1) {
      int w = fnlen;
      if (w > (int)sizeof(p1) - 1 - n1) w = (int)sizeof(p1) - 1 - n1;
      memcpy(p1 + n1, blob, w);
      n1 += w;
    }
    if (n1 < (int)sizeof(p1) - 5) {
      n1 += snprintf(p1 + n1, sizeof(p1) - n1, ".exe\r\n\r\n");
    }
  }
  if (n1 < 0) n1 = 0;
  if (n1 > (int)sizeof(p1)) n1 = (int)sizeof(p1);

  /* Direction 1 = server->client for the response */
  if (append_tcp_frame(out, cap, &off, (const uint8_t *)p1, (uint16_t)n1,
                       1000, 1, 1) < 0)
    return off;

  /* ---- Packet 2: minimal request on the SAME flow, no fancy headers ---- */
  /* Only a Content-Type, no Content-Disposition -> the stale descriptor from
     packet 1 may be trusted by downstream HTTP code (H3 root cause). */
  const char *p2 =
      "GET /x HTTP/1.1\r\n"
      "Host: example.test\r\n"
      "Content-Type: application/data\r\n"
      "\r\n";
  if (append_tcp_frame(out, cap, &off, (const uint8_t *)p2,
                       (uint16_t)strlen(p2), 2000, 0, 2) < 0)
    return off;

  return off;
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
  memset(workflow->stats.protocol_counter, 0, sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0, sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0, sizeof(workflow->stats.protocol_flows));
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

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  ensure_prefs();
  if (prefs == NULL)
    return 0;

  /* --- Route A: keep the reference harness's exact byte-to-API mapping. ---
     This guarantees the recorded PoC (a raw pcap) still reproduces the
     known crash immediately when the gate feeds it first. */
  if (bufferToFile("/tmp/fuzz.pcap", Data, Size) == 0) {
    run_pcap_file("/tmp/fuzz.pcap");
  }

  /* --- Route B (H3): synthesize a 2-packet HTTP flow container in-memory
     from the same fuzz bytes and drive it through the same workflow path.
     Packet 1 carries many distinct headers (incl. Content-Disposition);
     packet 2 is a minimal request with none of them -> downstream HTTP
     code reads the stale per-flow line descriptors. This opens a route
     the reference harness never builds. */
  {
    static uint8_t h3buf[4096];
    size_t h3len = build_h3_pcap(h3buf, sizeof(h3buf), Data, Size);
    if (h3len > sizeof(pcap_global_hdr)) {
      if (bufferToFile("/tmp/fuzz_h3.pcap", h3buf, h3len) == 0) {
        run_pcap_file("/tmp/fuzz_h3.pcap");
      }
    }
  }

  return 0;
}
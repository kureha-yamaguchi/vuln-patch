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

/* ---- in-memory pcap builder ---------------------------------------------- */

/* pcap global header (little-endian, DLT_EN10MB) */
static const uint8_t pcap_global_hdr[24] = {
  0xd4, 0xc3, 0xb2, 0xa1, /* magic */
  0x02, 0x00, 0x04, 0x00, /* version 2.4 */
  0x00, 0x00, 0x00, 0x00, /* thiszone */
  0x00, 0x00, 0x00, 0x00, /* sigfigs */
  0xff, 0xff, 0x00, 0x00, /* snaplen */
  0x01, 0x00, 0x00, 0x00  /* network = DLT_EN10MB */
};

static void put_u16(uint8_t *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }
static void put_u32(uint8_t *p, uint32_t v) {
  p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff;
}

/*
 * Build one pcap record (record hdr + Eth + IPv4 + TCP + payload) and
 * append it to buf (grown via realloc). ts_sec increments per packet.
 */
static uint8_t *append_tcp_packet(uint8_t *buf, size_t *buflen,
                                  const uint8_t *payload, uint16_t payload_len,
                                  uint16_t sport, uint16_t dport,
                                  uint32_t seq, uint32_t ack,
                                  uint32_t ts_sec) {
  const uint16_t eth_len = 14;
  const uint16_t ip_len  = 20;
  const uint16_t tcp_len = 20;
  const uint16_t l3_total = ip_len + tcp_len + payload_len;
  const uint16_t frame_len = eth_len + l3_total;
  const uint16_t rec_total = 16 + frame_len;

  uint8_t *nb = realloc(buf, *buflen + rec_total);
  if (nb == NULL) { return buf; }
  buf = nb;
  uint8_t *p = buf + *buflen;

  /* pcap record header */
  put_u32(p + 0, ts_sec);
  put_u32(p + 4, 0);          /* ts_usec */
  put_u32(p + 8, frame_len);  /* incl_len */
  put_u32(p + 12, frame_len); /* orig_len */
  p += 16;

  /* Ethernet */
  memset(p, 0xaa, 6);                 /* dst mac */
  memset(p + 6, 0xbb, 6);             /* src mac */
  put_u16(p + 12, 0x0800);            /* ethertype IPv4, big-endian */
  /* put_u16 is LE helper; ethertype must be BE: fix manually */
  p[12] = 0x08; p[13] = 0x00;
  uint8_t *ip = p + eth_len;

  /* IPv4 header (big-endian fields) */
  ip[0] = 0x45;                       /* version 4, IHL 5 */
  ip[1] = 0x00;                       /* tos */
  ip[2] = (l3_total >> 8) & 0xff;     /* total length hi */
  ip[3] = l3_total & 0xff;            /* total length lo */
  ip[4] = 0x00; ip[5] = 0x01;         /* id */
  ip[6] = 0x40; ip[7] = 0x00;         /* flags/frag (DF) */
  ip[8] = 0x40;                       /* ttl */
  ip[9] = 0x06;                       /* protocol TCP */
  ip[10] = 0x00; ip[11] = 0x00;       /* checksum (0 = ignored by ndpi) */
  ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 1;   /* src 10.0.0.1 */
  ip[16] = 10; ip[17] = 0; ip[18] = 0; ip[19] = 2;   /* dst 10.0.0.2 */

  uint8_t *tcp = ip + ip_len;
  tcp[0] = (sport >> 8) & 0xff; tcp[1] = sport & 0xff;
  tcp[2] = (dport >> 8) & 0xff; tcp[3] = dport & 0xff;
  put_u32(tcp + 4, 0); tcp[4] = (seq >> 24) & 0xff; tcp[5] = (seq >> 16) & 0xff;
  tcp[6] = (seq >> 8) & 0xff; tcp[7] = seq & 0xff;   /* seq (BE) */
  tcp[8] = (ack >> 24) & 0xff; tcp[9] = (ack >> 16) & 0xff;
  tcp[10] = (ack >> 8) & 0xff; tcp[11] = ack & 0xff; /* ack (BE) */
  tcp[12] = 0x50;                     /* data offset 5, no options */
  tcp[13] = 0x18;                     /* flags PSH|ACK */
  tcp[14] = 0xff; tcp[15] = 0xff;     /* window */
  tcp[16] = 0x00; tcp[17] = 0x00;     /* checksum */
  tcp[18] = 0x00; tcp[19] = 0x00;     /* urgent */

  if (payload_len)
    memcpy(tcp + tcp_len, payload, payload_len);

  *buflen += rec_total;
  return buf;
}

/* -------------------------------------------------------------------------- */

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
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
   * The recorded PoC is a .pcap file. To keep the exact byte-to-API mapping
   * for that seed, we first try to interpret (Data,Size) directly as a pcap:
   * if it begins with a pcap magic, feed it verbatim (this reproduces the
   * reference harness path and the PoC drives through unchanged).
   */
  int treat_as_raw_pcap = 0;
  if (Size >= 4) {
    if ((Data[0] == 0xd4 && Data[1] == 0xc3 && Data[2] == 0xb2 && Data[3] == 0xa1) ||
        (Data[0] == 0xa1 && Data[1] == 0xb2 && Data[2] == 0xc3 && Data[3] == 0xd4) ||
        (Data[0] == 0x4d && Data[1] == 0x3c && Data[2] == 0xb2 && Data[3] == 0xa1) ||
        (Data[0] == 0x0a && Data[1] == 0x0d && Data[2] == 0x0d && Data[3] == 0x0a)) {
      treat_as_raw_pcap = 1;
    }
  }

  uint8_t *pcapbuf = NULL;
  size_t pcaplen = 0;

  if (treat_as_raw_pcap) {
    pcapbuf = malloc(Size);
    if (pcapbuf == NULL) return 0;
    memcpy(pcapbuf, Data, Size);
    pcaplen = Size;
  } else {
    /*
     * H4 scaffold: build the RTSP-over-HTTP-tunnelling container ourselves.
     *
     * Carve two fuzzer-owned fields from the input:
     *   - the Content-Disposition value (packet 1)
     *   - the Accept value (packet 2); Content-Type is present in packet 2.
     *
     * Layout of (Data,Size):
     *   byte 0        : disp_len  (how many payload bytes feed the disposition)
     *   byte 1        : acc_len   (how many payload bytes feed the Accept value)
     *   rest          : [disp bytes][acc bytes]
     *
     * We do NOT clamp disp_len / acc_len to "safe" values — the fuzzer owns
     * the whole range, so lengths may well exceed the remaining payload; we
     * only bound them by what is actually available to avoid reading OOB from
     * our own Data buffer.
     */
    if (Size < 2) return 0;

    size_t off = 2;
    size_t avail = Size - off;
    size_t disp_len = Data[0];
    size_t acc_len  = Data[1];
    if (disp_len > avail) disp_len = avail;
    avail -= disp_len;
    if (acc_len > avail) acc_len = avail;

    const uint8_t *disp_bytes = Data + off;
    const uint8_t *acc_bytes  = Data + off + disp_len;

    /* ---- packet 1: HTTP request with Content-Disposition --------------- */
    /* Must have Content-Disposition long enough that content_disposition_line.len
       survives into the later packet. */
    char p1[1024];
    int n1 = 0;
    n1 += snprintf(p1 + n1, sizeof(p1) - n1,
                   "GET / HTTP/1.1\r\n"
                   "Host: example.com\r\n"
                   "Content-Type: application/octet-stream\r\n"
                   "Content-Disposition: attachment; filename=");
    /* splice fuzzer-owned disposition filename */
    for (size_t i = 0; i < disp_len && n1 < (int)sizeof(p1) - 8; i++) {
      unsigned char c = disp_bytes[i];
      if (c == '\r' || c == '\n' || c == '\0') c = 'A';
      p1[n1++] = (char)c;
    }
    /* ensure a reasonably long filename so disposition.len > threshold */
    while (n1 < 120 && n1 < (int)sizeof(p1) - 8) p1[n1++] = 'A';
    n1 += snprintf(p1 + n1, sizeof(p1) - n1, ".exe\r\n\r\n");

    /* ---- packet 2: request with Accept rtsp tunnelled + Content-Type,
            but NO Content-Disposition ---------------------------------- */
    char p2[1024];
    int n2 = 0;
    n2 += snprintf(p2 + n2, sizeof(p2) - n2,
                   "GET / HTTP/1.1\r\n"
                   "Host: example.com\r\n"
                   "Content-Type: application/x-rtsp-tunnelled\r\n"
                   "Accept: ");
    if (acc_len == 0) {
      /* default Accept value that triggers the RTSP acceptline path */
      n2 += snprintf(p2 + n2, sizeof(p2) - n2, "application/x-rtsp-tunnelled");
    } else {
      for (size_t i = 0; i < acc_len && n2 < (int)sizeof(p2) - 8; i++) {
        unsigned char c = acc_bytes[i];
        if (c == '\r' || c == '\n' || c == '\0') c = 'a';
        p2[n2++] = (char)c;
      }
    }
    n2 += snprintf(p2 + n2, sizeof(p2) - n2, "\r\n\r\n");

    pcapbuf = malloc(sizeof(pcap_global_hdr));
    if (pcapbuf == NULL) return 0;
    memcpy(pcapbuf, pcap_global_hdr, sizeof(pcap_global_hdr));
    pcaplen = sizeof(pcap_global_hdr);

    /* same 5-tuple for both packets, same direction (client->server) so the
       flow is a single TCP flow carrying two HTTP requests */
    pcapbuf = append_tcp_packet(pcapbuf, &pcaplen,
                                (const uint8_t *)p1, (uint16_t)n1,
                                12345, 80, 1000, 1, 1);
    pcapbuf = append_tcp_packet(pcapbuf, &pcaplen,
                                (const uint8_t *)p2, (uint16_t)n2,
                                12345, 80, 1000 + (uint32_t)n1, 1, 2);
  }

  if (bufferToFileFallback_write("/tmp/fuzz_rtsp.pcap", pcapbuf, pcaplen) != 0) {
    free(pcapbuf);
    return 0;
  }
  free(pcapbuf);

  pkts = pcap_open_offline("/tmp/fuzz_rtsp.pcap", errbuf);
  if (pkts == NULL) return 0;

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) { pcap_close(pkts); return 0; }

  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);
  memset(workflow->stats.protocol_counter, 0, sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0, sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0, sizeof(workflow->stats.protocol_flows));
  ndpi_finalize_initalization(workflow->ndpi_struct);

  r = pcap_next_ex(pkts, &header, &pkt);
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

  return 0;
}

/* small local file writer (avoid depending on reference harness's symbol) */
int bufferToFileFallback_write(const char *name, const uint8_t *Data, size_t Size) {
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
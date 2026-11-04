#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "reader_util.h"
#include "ndpi_api.h"
#include <pcap/pcap.h>

/* globals required by reader_util.c */
struct ndpi_workflow_prefs *prefs = NULL;
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/* ---- in-memory pcap builder ---- */

/* classic pcap global header (little-endian), DLT_EN10MB = 1 */
static const uint8_t pcap_global_hdr[24] = {
  0xd4, 0xc3, 0xb2, 0xa1, /* magic */
  0x02, 0x00, 0x04, 0x00, /* version 2.4 */
  0x00, 0x00, 0x00, 0x00, /* thiszone */
  0x00, 0x00, 0x00, 0x00, /* sigfigs */
  0xff, 0xff, 0x00, 0x00, /* snaplen */
  0x01, 0x00, 0x00, 0x00  /* DLT_EN10MB */
};

struct membuf {
  uint8_t *p;
  size_t len, cap;
};

static int mb_push(struct membuf *m, const uint8_t *d, size_t n) {
  if (m->len + n > m->cap) {
    size_t nc = (m->cap ? m->cap : 256);
    while (nc < m->len + n) nc *= 2;
    uint8_t *np = realloc(m->p, nc);
    if (!np) return -1;
    m->p = np; m->cap = nc;
  }
  memcpy(m->p + m->len, d, n);
  m->len += n;
  return 0;
}

static void put32(uint8_t *b, uint32_t v) {
  b[0]=v&0xff; b[1]=(v>>8)&0xff; b[2]=(v>>16)&0xff; b[3]=(v>>24)&0xff;
}

/* Append a pcap record carrying an Eth/IPv4/TCP frame with the given payload.
   dir: 0 = client->server, 1 = server->client (swap ports/addrs).
   seq: used to advance ts so records differ. */
static int add_tcp_packet(struct membuf *m, uint32_t ts,
                          int dir,
                          const uint8_t *payload, uint16_t plen) {
  uint8_t eth[14];
  uint8_t ip[20];
  uint8_t tcp[20];

  /* Ethernet */
  memset(eth, 0, sizeof(eth));
  eth[0]=0x02; eth[5]=0x01; /* dst mac */
  eth[6]=0x02; eth[11]=0x02; /* src mac */
  eth[12]=0x08; eth[13]=0x00; /* type IPv4 */

  uint16_t ip_total = 20 + 20 + plen;

  memset(ip, 0, sizeof(ip));
  ip[0]=0x45;          /* ver4 + ihl5 */
  ip[1]=0x00;
  ip[2]=(ip_total>>8)&0xff; ip[3]=ip_total&0xff;
  ip[4]=0x00; ip[5]=0x01;      /* id */
  ip[6]=0x40; ip[7]=0x00;      /* flags DF */
  ip[8]=0x40;                  /* ttl */
  ip[9]=0x06;                  /* proto TCP */
  ip[10]=0x00; ip[11]=0x00;    /* checksum (ignored by nDPI) */
  /* addrs */
  if (dir == 0) {
    ip[12]=10; ip[13]=0; ip[14]=0; ip[15]=1;  /* src */
    ip[16]=10; ip[17]=0; ip[18]=0; ip[19]=2;  /* dst */
  } else {
    ip[12]=10; ip[13]=0; ip[14]=0; ip[15]=2;
    ip[16]=10; ip[17]=0; ip[18]=0; ip[19]=1;
  }

  memset(tcp, 0, sizeof(tcp));
  /* client port 12345 (0x3039), server port 80 (0x0050) */
  if (dir == 0) {
    tcp[0]=0x30; tcp[1]=0x39; /* src */
    tcp[2]=0x00; tcp[3]=0x50; /* dst */
  } else {
    tcp[0]=0x00; tcp[1]=0x50;
    tcp[2]=0x30; tcp[3]=0x39;
  }
  /* seq/ack */
  tcp[4]=0x00; tcp[5]=0x00; tcp[6]=0x00; tcp[7]=0x01;
  tcp[8]=0x00; tcp[9]=0x00; tcp[10]=0x00; tcp[11]=0x01;
  tcp[12]=0x50;             /* data offset 5 */
  tcp[13]=0x18;             /* PSH+ACK */
  tcp[14]=0xff; tcp[15]=0xff; /* window */
  tcp[16]=0x00; tcp[17]=0x00; /* checksum */
  tcp[18]=0x00; tcp[19]=0x00;

  uint32_t caplen = 14 + 20 + 20 + plen;
  uint8_t rec[16];
  put32(rec+0, ts);        /* ts_sec */
  put32(rec+4, 0);         /* ts_usec */
  put32(rec+8, caplen);    /* incl_len */
  put32(rec+12, caplen);   /* orig_len */

  if (mb_push(m, rec, 16) < 0) return -1;
  if (mb_push(m, eth, 14) < 0) return -1;
  if (mb_push(m, ip, 20) < 0) return -1;
  if (mb_push(m, tcp, 20) < 0) return -1;
  if (plen && mb_push(m, payload, plen) < 0) return -1;
  return 0;
}

/* ---- run a built pcap buffer through the full workflow ---- */
static void run_pcap(const uint8_t *buf, size_t len) {
  char errbuf[PCAP_ERRBUF_SIZE];

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) return;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /* write to temp file (pcap_open_offline needs a file); keep it tiny/fast */
  const char *fname = "/tmp/fuzz_h7.pcap";
  FILE *fd = fopen(fname, "wb");
  if (!fd) return;
  if (fwrite(buf, 1, len, fd) != len) { fclose(fd); return; }
  fclose(fd);

  pcap_t *pkts = pcap_open_offline(fname, errbuf);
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
    /* exact-size buffer to let ASAN see overflows */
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
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /*
   * ANCHOR: if the input already looks like a pcap file (magic matches
   * the recorded PoC's a1 b2 3c 4d / d4 c3 b2 a1), feed it straight to the
   * workflow exactly as the reference harness does. This keeps the recorded
   * PoC a valid seed for the main bytes->API mapping.
   */
  if (size >= 4 &&
      ((data[0]==0xa1 && data[1]==0xb2 && data[2]==0x3c && data[3]==0x4d) ||
       (data[0]==0xd4 && data[1]==0xc3 && data[2]==0xb2 && data[3]==0xa1) ||
       (data[0]==0x4d && data[1]==0x3c && data[2]==0xb2 && data[3]==0xa1) ||
       (data[0]==0xa1 && data[1]==0xb2 && data[2]==0xc3 && data[3]==0xd4))) {
    run_pcap(data, size);
    return 0;
  }

  /*
   * EXPLORE (H7): synthesize a split-request HTTP flow in-memory and drive
   * it through the same public workflow API, so the fuzzer starts inside the
   * right dialect:
   *
   *   pkt1 (client->server): single-line "GET /x HTTP/1.1\r\n"
   *                          -> parsed_lines<=1 -> http_stage = dir+1
   *   pkt2 (client->server): an HTTP request carrying a long
   *                          Content-Disposition: attachment; filename=...
   *                          header. This populates content_disposition_line
   *                          into the (soon-to-be-freed) packet buffer.
   *   pkt3 (server->client): "HTTP/1.1 200 OK" response with a Content-Type
   *                          but NO Content-Disposition. On the stage-response
   *                          branch, ndpi_parse_packet_line_info() does not
   *                          clear content_disposition_line, so
   *                          ndpi_http_check_content() reads the stale/freed
   *                          pointer.
   *
   * The fuzzer OWNS the response headers (pkt2 disposition value + pkt3
   * header bytes) so it can vary lengths/content around the controlling
   * fields without being clamped to "safe" values.
   */
  if (size < 8) return 0;

  /* carve two slices of the fuzz bytes for the two header payloads */
  size_t half = size / 2;
  const uint8_t *slice_disp = data;              /* for pkt2 filename value */
  size_t slice_disp_len = half;
  const uint8_t *slice_resp = data + half;       /* for pkt3 extra headers */
  size_t slice_resp_len = size - half;

  /* cap payload sizes so each packet stays small/fast */
  if (slice_disp_len > 512) slice_disp_len = 512;
  if (slice_resp_len > 512) slice_resp_len = 512;

  struct membuf m;
  memset(&m, 0, sizeof(m));

  if (mb_push(&m, pcap_global_hdr, sizeof(pcap_global_hdr)) < 0) {
    free(m.p);
    return 0;
  }

  /* ---- packet 1: one-line GET request (fixed) ---- */
  {
    static const char req1[] = "GET /x HTTP/1.1\r\n";
    add_tcp_packet(&m, 1, 0, (const uint8_t *)req1, (uint16_t)(sizeof(req1) - 1));
  }

  /* ---- packet 2: request with a long Content-Disposition (fuzzed value) ---- */
  {
    /* Build:
       "POST /u HTTP/1.1\r\n"
       "Host: a\r\n"
       "Content-Disposition: attachment; filename=<fuzz>\r\n"
       "\r\n"
       The disposition value must be long enough that
       content_disposition_line.len > sizeof("attachment; filename") + ATTACHMENT_LEN,
       so the strncmp branch is taken when it is later read. */
    static const char p2a[] =
      "POST /u HTTP/1.1\r\n"
      "Host: a\r\n"
      "Content-Disposition: attachment; filename=";
    static const char p2b[] = "\r\n\r\n";

    size_t need = (sizeof(p2a) - 1) + slice_disp_len + (sizeof(p2b) - 1);
    uint8_t *pl = malloc(need);
    if (pl) {
      size_t off = 0;
      memcpy(pl + off, p2a, sizeof(p2a) - 1); off += sizeof(p2a) - 1;
      /* sanitize the fuzzed filename so it stays a single header line:
         keep printable-ish bytes, drop CR/LF so the header isn't split */
      for (size_t i = 0; i < slice_disp_len; i++) {
        uint8_t c = slice_disp[i];
        if (c == '\r' || c == '\n' || c == 0) c = '.';
        pl[off++] = c;
      }
      memcpy(pl + off, p2b, sizeof(p2b) - 1); off += sizeof(p2b) - 1;
      /* payload_packet_len is u_int16_t range in the headers; keep in range */
      if (off <= 0xffff)
        add_tcp_packet(&m, 2, 0, pl, (uint16_t)off);
      free(pl);
    }
  }

  /* ---- packet 3: server response, Content-Type but no Content-Disposition ---- */
  {
    /* Begins with "HTTP/1." so the stage-response branch / content-type path
       is taken. The fuzzer owns the trailing header block. */
    static const char p3a[] =
      "HTTP/1.1 200 OK\r\n"
      "Content-Type: application/";   /* fuzz appends mime + extra headers */
    static const char p3b[] = "\r\n\r\n";

    size_t need = (sizeof(p3a) - 1) + slice_resp_len + (sizeof(p3b) - 1);
    uint8_t *pl = malloc(need);
    if (pl) {
      size_t off = 0;
      memcpy(pl + off, p3a, sizeof(p3a) - 1); off += sizeof(p3a) - 1;
      /* let fuzzed bytes form the mime subtype and any following lines;
         keep raw bytes but guard against NUL which would truncate strings */
      for (size_t i = 0; i < slice_resp_len; i++) {
        uint8_t c = slice_resp[i];
        if (c == 0) c = ' ';
        pl[off++] = c;
      }
      memcpy(pl + off, p3b, sizeof(p3b) - 1); off += sizeof(p3b) - 1;
      if (off <= 0xffff)
        add_tcp_packet(&m, 3, 1, pl, (uint16_t)off);
      free(pl);
    }
  }

  /* ---- packet 4: another client->server request with Content-Type and
          again no Content-Disposition, to exercise the extra-packet /
          re-entrant stage on the same 5-tuple after detection ---- */
  {
    static const char p4[] =
      "GET /q HTTP/1.1\r\n"
      "Host: a\r\n"
      "Content-Type: video/mp4\r\n"
      "\r\n";
    add_tcp_packet(&m, 4, 0, (const uint8_t *)p4, (uint16_t)(sizeof(p4) - 1));
  }

  if (m.p) {
    run_pcap(m.p, m.len);
    free(m.p);
  }

  return 0;
}
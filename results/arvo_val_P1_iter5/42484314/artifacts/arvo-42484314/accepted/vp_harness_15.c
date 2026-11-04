#include "reader_util.h"
#include "ndpi_api.h"
#include <pcap/pcap.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>

#include <stdlib.h>
#include <string.h>

/* globals required by reader_util */
struct ndpi_workflow_prefs *prefs = NULL;
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

static struct ndpi_workflow *g_workflow = NULL;
static pcap_t *g_pcap = NULL;

static int init_once(void) {
  NDPI_PROTOCOL_BITMASK all;
  if (g_workflow) return 1;
  prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
  if (!prefs) return 0;
  prefs->decode_tunnels = 1;
  prefs->num_roots = 16;
  prefs->max_ndpi_flows = 1024;
  prefs->quiet_mode = 1;
  g_pcap = pcap_open_dead(DLT_EN10MB, 65535);
  if (!g_pcap) return 0;
  g_workflow = ndpi_workflow_init(prefs, g_pcap);
  if (!g_workflow) return 0;
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(g_workflow->ndpi_struct, &all);
  ndpi_finalize_initalization(g_workflow->ndpi_struct);
  return 1;
}

static size_t append(uint8_t *dst, size_t off, size_t cap, const void *src, size_t n) {
  if (off + n > cap) n = cap - off;
  memcpy(dst + off, src, n);
  return off + n;
}
#define APPS(s) off = append(pl, off, sizeof(pl), (s), sizeof(s) - 1)

static void put16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
static void put32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  struct ndpi_detection_module_struct *ndpi;
  struct ndpi_flow_struct *flow;
  struct ndpi_id_struct *cli_id, *srv_id;
  size_t pos = 0;
  u_int64_t tick = 0;
  int npkts;

  if (!init_once()) return 0;
  if (size < 4) return 0;
  ndpi = g_workflow->ndpi_struct;

  /* allocate a fresh flow and id structs that we own and free at the end */
  flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!flow) return 0;
  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  cli_id = ndpi_malloc(SIZEOF_ID_STRUCT);
  srv_id = ndpi_malloc(SIZEOF_ID_STRUCT);
  if (!cli_id || !srv_id) {
    if (cli_id) ndpi_free(cli_id);
    if (srv_id) ndpi_free(srv_id);
    ndpi_free_flow(flow);
    return 0;
  }
  memset(cli_id, 0, SIZEOF_ID_STRUCT);
  memset(srv_id, 0, SIZEOF_ID_STRUCT);

  npkts = (data[pos++] & 0x07) + 2; /* 2..9 packets */

  for (int p = 0; p < npkts && pos < size; p++) {
    uint8_t ctrl = data[pos++];
    int dir = ctrl & 1;                  /* 0 c->s, 1 s->c -> http_stage flip */
    int tmpl = (ctrl >> 1) & 0x07;       /* dialect selector */

    /* a chunk of fuzz bytes to splice into the template */
    size_t avail = (pos < size) ? (size - pos) : 0;
    size_t take = avail > 64 ? 64 : avail;
    const uint8_t *frag = data + pos;
    pos += take;

    uint8_t pl[1500];
    size_t off = 0;

    switch (tmpl) {
      case 0: /* full GET request with Content-Disposition (poisons descriptor) */
        APPS("GET /f HTTP/1.1\r\nHost: a.com\r\n"
             "Content-Type: application/octet-stream\r\n"
             "Content-Disposition: attachment; filename=");
        off = append(pl, off, sizeof(pl), frag, take);
        APPS(".exe\r\n\r\n");
        break;
      case 1: /* response with Content-Type but no Content-Disposition */
        APPS("HTTP/1.1 200 OK\r\nServer: x\r\n"
             "Content-Type: ");
        off = append(pl, off, sizeof(pl), frag, take);
        APPS("\r\n\r\n");
        break;
      case 2: /* single-line request -> stage transition */
        APPS("GET /");
        off = append(pl, off, sizeof(pl), frag, take);
        APPS(" HTTP/1.1\r\n");
        break;
      case 3: /* response application/mpeg style -> content_line read path */
        APPS("HTTP/1.1 206 Partial\r\n"
             "Content-Type: application/");
        off = append(pl, off, sizeof(pl), frag, take);
        APPS("\r\n\r\n");
        break;
      case 4: /* ookla policy-file-request (ookla_found path) */
        APPS("<policy-file-request/>");
        break;
      case 5: /* RTSP-over-HTTP accept line */
        APPS("GET / HTTP/1.1\r\nAccept: application/x-rtsp-tunnelled\r\n");
        off = append(pl, off, sizeof(pl), frag, take);
        APPS("\r\n\r\n");
        break;
      case 6: /* bare response line, no headers */
        APPS("HTTP/1.1 304 Not Modified\r\n\r\n");
        break;
      default: /* raw fuzzed payload */
        off = append(pl, off, sizeof(pl), frag, take);
        break;
    }

    if (off == 0) continue;

    /* build ethernet + ipv4 + tcp + payload into an exact-size heap buffer */
    size_t eth = 14, ip = 20, tcp = 20;
    size_t total = eth + ip + tcp + off;
    uint8_t *pkt = malloc(total);
    if (!pkt) break;
    memset(pkt, 0, eth + ip + tcp);

    /* ethernet */
    pkt[12] = 0x08; pkt[13] = 0x00; /* IPv4 */

    /* ipv4 */
    uint8_t *iph = pkt + eth;
    iph[0] = 0x45;                         /* version 4, ihl 5 */
    put16(iph + 2, (uint16_t)(ip + tcp + off));
    iph[8] = 64;                           /* ttl */
    iph[9] = 6;                            /* TCP */
    if (dir == 0) {
      put32(iph + 12, 0x0a000001);         /* src client */
      put32(iph + 16, 0x0a000002);         /* dst server */
    } else {
      put32(iph + 12, 0x0a000002);
      put32(iph + 16, 0x0a000001);
    }

    /* tcp */
    uint8_t *tcph = iph + ip;
    if (dir == 0) {
      put16(tcph + 0, 12345);              /* client port */
      put16(tcph + 2, 80);                 /* server port */
    } else {
      put16(tcph + 0, 80);
      put16(tcph + 2, 12345);
    }
    put32(tcph + 4, 1000 + p * 100);       /* seq */
    put32(tcph + 8, 1);                    /* ack */
    tcph[12] = 0x50;                       /* data offset = 5 */
    tcph[13] = 0x18;                       /* PSH|ACK */
    put16(tcph + 14, 0xffff);              /* window */

    memcpy(tcph + tcp, pl, off);

    /* feed the IP layer directly to the detection engine */
    const unsigned char *ipframe = pkt + eth;
    unsigned short iplen = (unsigned short)(ip + tcp + off);

    ndpi_detection_process_packet(ndpi, flow, ipframe, iplen,
                                  tick, cli_id, srv_id);

    tick += 1000;
    free(pkt);   /* free the buffer the library's line descriptors may still point into */
  }

  /* giveup also consumes any leftover packet line descriptors */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi, flow, 1, &guessed);
  }

  ndpi_free_flow(flow);
  ndpi_free(cli_id);
  ndpi_free(srv_id);
  return 0;
}
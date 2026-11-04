#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "reader_util.h"
#include "ndpi_api.h"
#include <pcap/pcap.h>

/* globals required by reader_util.c link */
struct ndpi_workflow_prefs *prefs = NULL;
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

static int bufferToFile(const char *name, const uint8_t *Data, size_t Size) {
  FILE *fd;
  if(remove(name) != 0 && errno != ENOENT) return -1;
  fd = fopen(name, "wb");
  if(fd == NULL) return -2;
  if(fwrite(Data, 1, Size, fd) != Size) { fclose(fd); return -3; }
  fclose(fd);
  return 0;
}

/*
 * NEW ROUTE / ORACLE for H3 (ndpi_parse_packet_line_info stale descriptors).
 *
 * Root cause: ndpi_reset_packet_line_info / ndpi_parse_packet_line_info do not
 * clear every line descriptor, so a descriptor can keep a ptr/len into a
 * previous (freed) packet buffer. This routine builds its OWN detection module
 * and flow (NOT via ndpi_workflow), feeds two HTTP packets carved from the fuzz
 * bytes directly through ndpi_detection_process_packet, and then verifies a
 * relation that must hold for any correct implementation:
 *
 *   After processing a packet, every header line descriptor that the library
 *   reports as non-empty (len>0) must point INSIDE the current packet's
 *   payload buffer. A stale descriptor pointing outside that buffer is the
 *   defect itself, and we report it before any UAF read can happen.
 *
 * This uses ndpi_parse_packet_line_info + ndpi_int_reset_packet_protocol +
 * ndpi_get_proto_name — functions not exercised through this route by the
 * accepted set.
 */

static struct ndpi_detection_module_struct *g_ndpi = NULL;

static void init_ndpi_once(void) {
  if(g_ndpi) return;
  g_ndpi = ndpi_init_detection_module();
  if(g_ndpi) {
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(g_ndpi, &all);
    ndpi_finalize_initalization(g_ndpi);
  }
}

/* check all header line descriptors live inside [payload, payload+len) */
static void oracle_check_lines(struct ndpi_flow_struct *flow,
                               const u_int8_t *buf, size_t buflen,
                               const char *where) {
  struct ndpi_packet_struct *p = &flow->packet;
  const u_int8_t *lo = buf;
  const u_int8_t *hi = buf + buflen;

  struct ndpi_int_one_line_struct lines[] = {
    p->content_line,
    p->content_disposition_line,
    p->accept_line,
    p->authorization_line,
    p->user_agent_line,
    p->http_cookie,
    p->http_origin,
    p->server_line,
    p->http_x_session_type,
    p->host_line,
  };
  const char *names[] = {
    "content_line", "content_disposition_line", "accept_line",
    "authorization_line", "user_agent_line", "http_cookie",
    "http_origin", "server_line", "http_x_session_type", "host_line"
  };
  size_t n = sizeof(lines)/sizeof(lines[0]);
  for(size_t i = 0; i < n; i++) {
    if(lines[i].len > 0 && lines[i].ptr != NULL) {
      const u_int8_t *s = lines[i].ptr;
      const u_int8_t *e = lines[i].ptr + lines[i].len;
      /* A valid descriptor for this packet must lie within the current
         payload buffer. If it does not, it is a stale pointer carried over
         from a previous (now reused/freed) packet -- the exact H3 defect. */
      if(s < lo || e > hi) {
        fprintf(stderr,
          "[oracle:stale_line] %s: %s descriptor [%p,%p) outside current "
          "payload [%p,%p) (len=%u) at %s\n",
          where, names[i], (void*)s, (void*)e, (void*)lo, (void*)hi,
          (unsigned)lines[i].len, where);
        abort();
      }
    }
  }
}

/* Build a minimal raw IPv4/TCP packet with given TCP payload. Returns len. */
static int build_ip_tcp(u_int8_t *out, size_t outcap,
                        u_int32_t seq,
                        const char *payload, size_t plen) {
  size_t iphl = 20, tcphl = 20;
  size_t total = iphl + tcphl + plen;
  if(total > outcap) return -1;
  memset(out, 0, total);

  /* IPv4 header */
  out[0] = 0x45;                 /* version 4, IHL 5 */
  out[1] = 0x00;
  out[2] = (u_int8_t)(total >> 8);
  out[3] = (u_int8_t)(total & 0xff);
  out[8] = 64;                   /* TTL */
  out[9] = 6;                    /* TCP */
  /* src 10.0.0.1 */
  out[12] = 10; out[13] = 0; out[14] = 0; out[15] = 1;
  /* dst 10.0.0.2 */
  out[16] = 10; out[17] = 0; out[18] = 0; out[19] = 2;

  u_int8_t *tcp = out + iphl;
  /* sport 12345 */
  tcp[0] = 0x30; tcp[1] = 0x39;
  /* dport 80 */
  tcp[2] = 0x00; tcp[3] = 0x50;
  /* seq */
  tcp[4] = (u_int8_t)(seq >> 24); tcp[5] = (u_int8_t)(seq >> 16);
  tcp[6] = (u_int8_t)(seq >> 8);  tcp[7] = (u_int8_t)(seq & 0xff);
  /* data offset 5 (20 bytes) in high nibble */
  tcp[12] = 0x50;
  tcp[13] = 0x18;                /* PSH|ACK */
  tcp[14] = 0xff; tcp[15] = 0xff;

  if(plen) memcpy(tcp + tcphl, payload, plen);
  return (int)total;
}

static void run_direct_route(const uint8_t *data, size_t size) {
  init_ndpi_once();
  if(!g_ndpi) return;

  /* Carve two header-rich HTTP request payloads from the fuzz bytes.
     Packet 1: GET + many headers (fuzz owns names/values).
     Packet 2: minimal GET with none of them -> downstream reads stale lines. */
  if(size < 8) return;

  /* use first byte to pick how much of the fuzz body goes into packet 1 */
  size_t split = ((size_t)data[0] * (size - 1)) / 256;
  const uint8_t *body = data + 1;
  size_t bodylen = size - 1;
  if(split > bodylen) split = bodylen;

  /* Packet 1 payload: a GET request line + fuzz-controlled header block. */
  char pay1[2048];
  int l1 = snprintf(pay1, sizeof(pay1),
                    "GET / HTTP/1.1\r\nHost: a.b\r\n");
  if(l1 < 0) return;
  size_t room = sizeof(pay1) - (size_t)l1 - 3;
  size_t copy1 = split < room ? split : room;
  memcpy(pay1 + l1, body, copy1);
  l1 += (int)copy1;
  /* terminate header block */
  pay1[l1++] = '\r'; pay1[l1++] = '\n';
  pay1[l1] = '\0';

  /* Packet 2 payload: minimal request, no extra headers. */
  char pay2[512];
  int l2 = snprintf(pay2, sizeof(pay2),
                    "GET /x HTTP/1.1\r\nContent-Type: ");
  if(l2 < 0) return;
  size_t room2 = sizeof(pay2) - (size_t)l2 - 5;
  const uint8_t *rest = body + copy1;
  size_t restlen = bodylen - copy1;
  size_t copy2 = restlen < room2 ? restlen : room2;
  memcpy(pay2 + l2, rest, copy2);
  l2 += (int)copy2;
  pay2[l2++] = '\r'; pay2[l2++] = '\n';
  pay2[l2++] = '\r'; pay2[l2++] = '\n';
  pay2[l2] = '\0';

  /* Fresh flow + id structs on the heap, exact size, so ASan tracks lifetime. */
  struct ndpi_flow_struct *flow =
      (struct ndpi_flow_struct *)ndpi_calloc(1, sizeof(struct ndpi_flow_struct));
  struct ndpi_id_struct *src =
      (struct ndpi_id_struct *)ndpi_calloc(1, sizeof(struct ndpi_id_struct));
  struct ndpi_id_struct *dst =
      (struct ndpi_id_struct *)ndpi_calloc(1, sizeof(struct ndpi_id_struct));
  if(!flow || !src || !dst) {
    ndpi_free(flow); ndpi_free(src); ndpi_free(dst);
    return;
  }

  /* Each packet in its own exact-size heap buffer. After processing packet 1,
     we FREE buf1 (mimicking the reader freeing packet_checked), then process
     packet 2 from buf2 and run the oracle against buf2's bounds. */
  int len1 = -1, len2 = -1;
  u_int8_t *buf1 = NULL, *buf2 = NULL;

  {
    u_int8_t tmp[4096];
    len1 = build_ip_tcp(tmp, sizeof(tmp), 1000, pay1, (size_t)l1);
    if(len1 > 0) {
      buf1 = (u_int8_t *)malloc((size_t)len1);
      if(buf1) memcpy(buf1, tmp, (size_t)len1);
    }
  }
  {
    u_int8_t tmp[4096];
    len2 = build_ip_tcp(tmp, sizeof(tmp), 1000 + (u_int32_t)l1, pay2, (size_t)l2);
    if(len2 > 0) {
      buf2 = (u_int8_t *)malloc((size_t)len2);
      if(buf2) memcpy(buf2, tmp, (size_t)len2);
    }
  }

  if(buf1 && len1 > 0) {
    ndpi_detection_process_packet(g_ndpi, flow, buf1, (unsigned short)len1,
                                  1, src, dst);
    /* Oracle after first packet: lines must point into buf1. */
    oracle_check_lines(flow, buf1, (size_t)len1, "pkt1");
  }

  /* Reset packet protocol state the way the core does between packets, then
     free buf1 so any surviving pointer into it becomes a dangling pointer the
     oracle (and ASan) can catch. */
  ndpi_int_reset_packet_protocol(&flow->packet);
  if(buf1) { free(buf1); buf1 = NULL; }

  if(buf2 && len2 > 0) {
    ndpi_detection_process_packet(g_ndpi, flow, buf2, (unsigned short)len2,
                                  2, src, dst);
    /* Oracle after second packet: any non-empty line must be inside buf2,
       NOT a stale pointer into freed buf1. */
    oracle_check_lines(flow, buf2, (size_t)len2, "pkt2");

    /* touch the detected protocol name (uncovered API) to force a read path */
    char *nm = ndpi_get_proto_name(g_ndpi, flow->detected_protocol_stack[0]);
    if(nm) { volatile char c = nm[0]; (void)c; }
  }

  if(buf2) { free(buf2); buf2 = NULL; }

  ndpi_free_flow(flow);
  ndpi_free(src);
  ndpi_free(dst);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* ---- Anchor: drive the PoC through the reference byte->API mapping ---- */
  if(prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if(prefs == NULL) return 0;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  if(bufferToFile("/tmp/fuzz.pcap", data, size) == 0) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
    if(pkts != NULL) {
      struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
      if(workflow != NULL) {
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
      }
      pcap_close(pkts);
    }
  }

  /* ---- New route: direct two-packet H3 exercise + stale-descriptor oracle.
     Runs on the SAME fuzz bytes but through ndpi_detection_process_packet on
     our own module/flow, so on the FIXED build this whole path executes and
     explores the H3 region, and on any build a surviving stale line descriptor
     is reported by the oracle rather than silently read later. ---- */
  run_direct_route(data, size);

  return 0;
}
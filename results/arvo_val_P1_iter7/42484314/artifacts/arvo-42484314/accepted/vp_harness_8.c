#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* globals required by reader_util.c linkage */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/* Keep a single detection module alive across invocations (fast init). */
static struct ndpi_detection_module_struct *g_ndpi = NULL;

static void init_once(void) {
  if (g_ndpi != NULL)
    return;

  /* Build a throwaway workflow to obtain a fully finalized ndpi module.
     ndpi_workflow_init() internally calls ndpi_init_detection_module() with
     the correct arguments for this checkout, so we avoid the version-specific
     signature of that function entirely. */
  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL)
      return;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 1;
  }

  /* We need a pcap handle to init a workflow. Create a minimal in-memory
     pcap by writing a tiny valid file, opening it, initing the workflow,
     then stealing its ndpi_struct. */
  {
    static const uint8_t pcap_hdr[24] = {
      0xd4, 0xc3, 0xb2, 0xa1, /* magic (little endian) */
      0x02, 0x00, 0x04, 0x00, /* version 2.4 */
      0x00, 0x00, 0x00, 0x00, /* thiszone */
      0x00, 0x00, 0x00, 0x00, /* sigfigs */
      0x00, 0x00, 0x04, 0x00, /* snaplen 262144 */
      0x01, 0x00, 0x00, 0x00  /* linktype DLT_EN10MB */
    };
    FILE *fd = fopen("/tmp/ndpi_init.pcap", "wb");
    if (fd) {
      fwrite(pcap_hdr, 1, sizeof(pcap_hdr), fd);
      fclose(fd);
    }
    {
      char errbuf[PCAP_ERRBUF_SIZE];
      pcap_t *p = pcap_open_offline("/tmp/ndpi_init.pcap", errbuf);
      if (p) {
        struct ndpi_workflow *wf = ndpi_workflow_init(prefs, p);
        if (wf) {
          NDPI_PROTOCOL_BITMASK all;
          NDPI_BITMASK_SET_ALL(all);
          ndpi_set_protocol_detection_bitmask2(wf->ndpi_struct, &all);
          ndpi_finalize_initalization(wf->ndpi_struct);
          /* Steal the module and detach it from the workflow so freeing the
             workflow does not free our module. */
          g_ndpi = wf->ndpi_struct;
          wf->ndpi_struct = NULL;
          ndpi_workflow_free(wf);
        }
        pcap_close(p);
      }
    }
  }
}

/* IPv4 header checksum */
static u_int16_t ip_checksum(const u_int8_t *buf, int len) {
  u_int32_t sum = 0;
  int i;
  for (i = 0; i + 1 < len; i += 2)
    sum += (buf[i] << 8) | buf[i + 1];
  if (i < len)
    sum += buf[i] << 8;
  while (sum >> 16)
    sum = (sum & 0xffff) + (sum >> 16);
  return (u_int16_t)(~sum);
}

/* Build an IPv4/TCP packet into out, return total length. Caller guarantees
   out has room for 20 + 20 + payload_len bytes. */
static int build_ipv4_tcp(u_int8_t *out,
                          u_int32_t saddr, u_int32_t daddr,
                          u_int16_t sport, u_int16_t dport,
                          u_int32_t seq, u_int32_t ack,
                          const u_int8_t *payload, int payload_len) {
  int total = 20 + 20 + payload_len;
  u_int16_t cks;

  memset(out, 0, 20 + 20);

  /* IPv4 header */
  out[0] = 0x45;                 /* version 4, IHL 5 */
  out[1] = 0x00;                 /* tos */
  out[2] = (total >> 8) & 0xff;  /* total length */
  out[3] = total & 0xff;
  out[4] = 0x00; out[5] = 0x01;  /* id */
  out[6] = 0x40; out[7] = 0x00;  /* flags: don't fragment */
  out[8] = 0x40;                 /* ttl */
  out[9] = 0x06;                 /* protocol TCP */
  out[10] = 0x00; out[11] = 0x00;/* checksum (fill later) */
  out[12] = (saddr >> 24) & 0xff;
  out[13] = (saddr >> 16) & 0xff;
  out[14] = (saddr >> 8) & 0xff;
  out[15] = saddr & 0xff;
  out[16] = (daddr >> 24) & 0xff;
  out[17] = (daddr >> 16) & 0xff;
  out[18] = (daddr >> 8) & 0xff;
  out[19] = daddr & 0xff;

  cks = ip_checksum(out, 20);
  out[10] = (cks >> 8) & 0xff;
  out[11] = cks & 0xff;

  /* TCP header */
  out[20] = (sport >> 8) & 0xff;
  out[21] = sport & 0xff;
  out[22] = (dport >> 8) & 0xff;
  out[23] = dport & 0xff;
  out[24] = (seq >> 24) & 0xff;
  out[25] = (seq >> 16) & 0xff;
  out[26] = (seq >> 8) & 0xff;
  out[27] = seq & 0xff;
  out[28] = (ack >> 24) & 0xff;
  out[29] = (ack >> 16) & 0xff;
  out[30] = (ack >> 8) & 0xff;
  out[31] = ack & 0xff;
  out[32] = 0x50;                /* data offset 5 (20 bytes), reserved */
  out[33] = 0x18;               /* flags: PSH + ACK */
  out[34] = 0xff; out[35] = 0xff;/* window */
  out[36] = 0x00; out[37] = 0x00;/* checksum (unchecked by ndpi) */
  out[38] = 0x00; out[39] = 0x00;/* urgent ptr */

  if (payload_len > 0)
    memcpy(out + 40, payload, payload_len);

  return total;
}

/*
 * H5 route: split/truncated HTTP request (stage 1/2 path).
 *
 * Packet 1 is a single-line GET request from side A -> side B. This sets
 * http_stage = direction+1 and stores packet->http_method.ptr into the
 * PERSISTENT packet struct, pointing into packet 1's buffer (which we free
 * immediately after processing it).
 *
 * Packet 2 drives the flow forward from the other direction, re-entering
 * ndpi_check_http_tcp at the non-zero stage where the stored method/line
 * pointers from the freed packet-1 buffer may be consulted.
 *
 * We let the fuzzer own the method token / URL of packet 1 and the full
 * payload of packet 2, so it can steer which line fields get populated and
 * whether a Content-Disposition / Content-Type survives across segments.
 */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  init_once();
  if (g_ndpi == NULL)
    return 0;

  if (size < 8)
    return 0;

  /* Carve a split point: first 2 bytes choose how much of the fuzz payload
     goes into packet 1 vs packet 2. */
  u_int16_t split = ((u_int16_t)data[0] << 8) | data[1];
  const uint8_t *body = data + 2;
  size_t body_len = size - 2;

  size_t p1_fuzz = split % (body_len + 1);
  size_t p2_fuzz = body_len - p1_fuzz;

  /* Clamp to avoid absurd allocations but still give the fuzzer a wide range
     (packets can be large; max segment payload well above 256 to let the
     u_int8_t truncation sibling surface on neighbouring harnesses). */
  if (p1_fuzz > 60000) p1_fuzz = 60000;
  if (p2_fuzz > 60000) p2_fuzz = 60000;

  /* ---- Build packet 1 payload: a (possibly single-line) HTTP request ---- */
  static const char method[] = "GET /";
  size_t m1 = sizeof(method) - 1;
  size_t pl1 = m1 + p1_fuzz;
  uint8_t *pay1 = (uint8_t *)malloc(pl1 ? pl1 : 1);
  if (!pay1)
    return 0;
  memcpy(pay1, method, m1);
  if (p1_fuzz)
    memcpy(pay1 + m1, body, p1_fuzz);

  /* ---- Build packet 2 payload: fuzzer-controlled continuation/response --- */
  size_t pl2 = p2_fuzz;
  uint8_t *pay2 = (uint8_t *)malloc(pl2 ? pl2 : 1);
  if (!pay2) {
    free(pay1);
    return 0;
  }
  if (p2_fuzz)
    memcpy(pay2, body + p1_fuzz, p2_fuzz);

  /* Flow + per-host id structs owned by us for this invocation. */
  struct ndpi_flow_struct *flow =
      (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  struct ndpi_id_struct *src =
      (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst =
      (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);

  if (flow == NULL || src == NULL || dst == NULL) {
    if (flow) ndpi_free(flow);
    if (src) ndpi_free(src);
    if (dst) ndpi_free(dst);
    free(pay1);
    free(pay2);
    return 0;
  }

  memset(flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  /* Two full IP/TCP frames. Fixed 5-tuple, swapped per direction. */
  u_int32_t ip_a = 0x0a000001; /* 10.0.0.1 */
  u_int32_t ip_b = 0x0a000002; /* 10.0.0.2 */
  u_int16_t port_a = 0xabcd;
  u_int16_t port_b = 80;

  {
    uint8_t *frame1 = (uint8_t *)malloc(40 + pl1);
    uint8_t *frame2 = (uint8_t *)malloc(40 + pl2);
    if (frame1 && frame2) {
      int flen1 = build_ipv4_tcp(frame1, ip_a, ip_b, port_a, port_b,
                                 1000, 0, pay1, (int)pl1);
      int flen2 = build_ipv4_tcp(frame2, ip_b, ip_a, port_b, port_a,
                                 2000, 1000 + (u_int32_t)pl1,
                                 pay2, (int)pl2);

      /* Packet 1: side A -> B. Sets http_stage and stashes line/method
         pointers into the persistent flow->packet, pointing into frame1. */
      ndpi_detection_process_packet(g_ndpi, flow, frame1,
                                    (unsigned short)flen1,
                                    1 /* tick */, src, dst);

      /* Free packet 1's buffer BEFORE processing packet 2, so any pointer
         into frame1 that survived the reset path is now dangling. This is the
         H5 root-cause condition: persistent flow/packet state still pointing
         at freed memory. */
      free(frame1);
      frame1 = NULL;

      /* Packet 2: side B -> A. Re-enters ndpi_check_http_tcp at the non-zero
         stage, which may consult the stale method/line pointers. */
      ndpi_detection_process_packet(g_ndpi, flow, frame2,
                                    (unsigned short)flen2,
                                    2 /* tick */, dst, src);

      free(frame2);
      frame2 = NULL;
    }
    if (frame1) free(frame1);
    if (frame2) free(frame2);
  }

  /* We own flow/src/dst and the payload scratch; the module keeps no
     references to them after processing returns. */
  ndpi_free(flow);
  ndpi_free(src);
  ndpi_free(dst);
  free(pay1);
  free(pay2);

  return 0;
}
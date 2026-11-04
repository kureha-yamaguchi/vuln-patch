#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Globals expected by reader_util.c link environment */
struct ndpi_workflow_prefs *prefs = NULL;

int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

/*
 * H8: ndpi_search_applejuice_tcp
 *
 * Route: instead of driving a .pcap through the generic reader workflow
 * (the route the original harness and the accepted set already walk), this
 * harness opens a NEW public entry point into the detection region:
 *   ndpi_init_detection_module / ndpi_flow_malloc /
 *   ndpi_detection_process_packet / ndpi_detection_giveup
 * are driven DIRECTLY on hand-built IPv4/TCP packets, so that the applejuice
 * dissector (ndpi_search_applejuice_tcp) and the HTTP extra-packet path see
 * persistent flow/packet state carried from a prior, freed packet buffer.
 *
 * The root-cause assumption (persistent flow->packet state still points at
 * live memory across packets) is probed by: (1) feeding a first packet whose
 * payload we then FREE, (2) feeding a short/malformed follow-up packet that
 * ndpi_process_extra_packet's "packetlen < 20" branch bails on without
 * re-initialising the packet header, leaving the dissector reading the
 * already-freed prior payload.
 *
 * To keep the recorded PoC valid as a seed, the whole fuzz buffer is also
 * routed verbatim through the generic workflow (same bytes-to-API mapping as
 * the reference harness) via a temp pcap.
 */

static struct ndpi_detection_module_struct *module = NULL;

static int bufferToFile(const char *name, const uint8_t *Data, size_t Size) {
  FILE *fd;
  if (remove(name) != 0) {
    if (errno != ENOENT)
      return -1;
  }
  fd = fopen(name, "wb");
  if (fd == NULL)
    return -2;
  if (fwrite(Data, 1, Size, fd) != Size) {
    fclose(fd);
    return -3;
  }
  fclose(fd);
  return 0;
}

/* Build a minimal IPv4 + TCP packet with the given payload. Returns malloc'd
 * buffer (caller frees) and sets *out_len. */
static unsigned char *build_ip_tcp(const unsigned char *payload, int payload_len,
                                   u_int16_t sport, u_int16_t dport,
                                   u_int32_t saddr, u_int32_t daddr,
                                   unsigned short *out_len) {
  const int ip_hl = 20;
  const int tcp_hl = 20;
  int tot = ip_hl + tcp_hl + payload_len;
  unsigned char *p = (unsigned char *)malloc(tot);
  if (!p) return NULL;
  memset(p, 0, tot);

  /* IPv4 header */
  p[0] = 0x45;                 /* version 4, ihl 5 */
  p[1] = 0x00;                 /* tos */
  p[2] = (tot >> 8) & 0xff;    /* total length */
  p[3] = tot & 0xff;
  p[4] = 0; p[5] = 0;          /* id */
  p[6] = 0x40; p[7] = 0;       /* flags/frag (DF) */
  p[8] = 64;                   /* ttl */
  p[9] = 6;                    /* protocol TCP */
  p[10] = 0; p[11] = 0;        /* checksum (unchecked) */
  memcpy(&p[12], &saddr, 4);
  memcpy(&p[16], &daddr, 4);

  /* TCP header */
  unsigned char *t = p + ip_hl;
  t[0] = (sport >> 8) & 0xff; t[1] = sport & 0xff;
  t[2] = (dport >> 8) & 0xff; t[3] = dport & 0xff;
  /* seq */
  t[4] = 0; t[5] = 0; t[6] = 0; t[7] = 1;
  /* ack */
  t[8] = 0; t[9] = 0; t[10] = 0; t[11] = 0;
  t[12] = (tcp_hl / 4) << 4;   /* data offset */
  t[13] = 0x18;                /* PSH|ACK */
  t[14] = 0xff; t[15] = 0xff;  /* window */
  t[16] = 0; t[17] = 0;        /* checksum */
  t[18] = 0; t[19] = 0;        /* urg ptr */

  if (payload_len > 0 && payload != NULL)
    memcpy(p + ip_hl + tcp_hl, payload, payload_len);

  *out_len = (unsigned short)tot;
  return p;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* ---------- One-time init of a direct detection module ---------- */
  if (module == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    module = ndpi_init_detection_module(ndpi_no_prefs);
    if (module == NULL)
      return 0;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }

  /* ---------- NEW ROUTE: direct process_packet on hand-built frames ----------
   * Drive the applejuice dissector and the stale-packet-state assumption
   * through ndpi_detection_process_packet directly, BEFORE the generic
   * workflow anchor below, so that on the fixed build this route still runs.
   */
  {
    struct ndpi_flow_struct *flow =
        (struct ndpi_flow_struct *)ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    struct ndpi_id_struct *src =
        (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);
    struct ndpi_id_struct *dst =
        (struct ndpi_id_struct *)ndpi_malloc(SIZEOF_ID_STRUCT);

    if (flow && src && dst) {
      memset(flow, 0, SIZEOF_FLOW_STRUCT);
      memset(src, 0, SIZEOF_ID_STRUCT);
      memset(dst, 0, SIZEOF_ID_STRUCT);

      /* Carve a few control bytes from the fuzz input; give the fuzzer the
       * whole range (no clamping to "safe" values). */
      u_int16_t sport = 1234, dport = 4321;
      u_int32_t saddr = 0x0100000a, daddr = 0x0200000a;
      int second_len = 0; /* length of follow-up payload, may be < needed */
      if (size >= 6) {
        sport = (u_int16_t)((data[0] << 8) | data[1]);
        dport = (u_int16_t)((data[2] << 8) | data[3]);
        second_len = (int)data[4]; /* 0..255, fuzzer owns it */
        saddr ^= data[5];
      }

      /* --- Packet 1: applejuice handshake "ajprot\r\n" + fuzz tail ---
       * This sets flow->packet.payload to point into a buffer we then free,
       * so any later dissector that reads stale payload touches freed memory.
       */
      {
        unsigned char ajpay[64];
        int tail = 0;
        memcpy(ajpay, "ajprot\r\n", 8);
        if (size > 8) {
          tail = (int)(size - 8);
          if (tail > (int)sizeof(ajpay) - 8) tail = (int)sizeof(ajpay) - 8;
          memcpy(ajpay + 8, data + 8, tail);
        }
        unsigned short plen = 0;
        unsigned char *pkt = build_ip_tcp(ajpay, 8 + tail, sport, dport,
                                          saddr, daddr, &plen);
        if (pkt) {
          /* Exact-size copy so ASAN catches reads past the real payload. */
          unsigned char *checked = (unsigned char *)malloc(plen);
          if (checked) {
            memcpy(checked, pkt, plen);
            ndpi_detection_process_packet(module, flow, checked, plen,
                                          (u_int64_t)1, src, dst);
            /* Reader owns nothing here: free our own exact copy, mimicking the
             * reference harness freeing packet_checked each iteration. This is
             * exactly the stale-pointer precondition: flow->packet may still
             * reference 'checked' on the next packet. */
            free(checked);
          }
          free(pkt);
        }
      }

      /* --- Packet 2: short / possibly malformed follow-up ---
       * If detection kicked in, this goes through ndpi_process_extra_packet,
       * which has a "packetlen < 20" early-return BEFORE re-initialising the
       * packet header. The fuzzer controls second_len so it can hit that
       * branch, leaving dissectors reading freed packet-1 payload. */
      {
        unsigned char spay[32];
        int sl = second_len;
        if (sl > (int)sizeof(spay)) sl = (int)sizeof(spay);
        for (int i = 0; i < sl; i++)
          spay[i] = (unsigned char)(data ? data[(i) % (size ? size : 1)] : 0);

        unsigned short plen = 0;
        unsigned char *pkt = build_ip_tcp(spay, sl, sport, dport,
                                          saddr, daddr, &plen);
        if (pkt) {
          /* Intentionally also let the raw packetlen possibly be tiny: pass a
           * length that the fuzzer can shrink below 20 via second_len. */
          unsigned short pass_len = plen;
          if (second_len < 20)
            pass_len = (unsigned short)second_len; /* < 20 -> extra-packet bail */
          unsigned char *checked = (unsigned char *)malloc(plen);
          if (checked) {
            memcpy(checked, pkt, plen);
            ndpi_detection_process_packet(module, flow, checked, pass_len,
                                          (u_int64_t)2, src, dst);
            free(checked);
          }
          free(pkt);
        }
      }

      /* --- Packet 3: HTTP request to exercise the extra-packet re-entry with
       * stale line state (the http_check_content family). Use a Content-
       * Disposition-less GET after possible detection. --- */
      {
        static const char httpreq[] =
            "GET /x HTTP/1.1\r\nHost: a\r\nContent-Type: video/mpeg\r\n\r\n";
        unsigned short plen = 0;
        unsigned char *pkt = build_ip_tcp((const unsigned char *)httpreq,
                                          (int)sizeof(httpreq) - 1,
                                          sport, dport, saddr, daddr, &plen);
        if (pkt) {
          unsigned char *checked = (unsigned char *)malloc(plen);
          if (checked) {
            memcpy(checked, pkt, plen);
            ndpi_detection_process_packet(module, flow, checked, plen,
                                          (u_int64_t)3, src, dst);
            free(checked);
          }
          free(pkt);
        }
      }

      /* Final giveup to flush deferred guessing on the flow. */
      {
        u_int8_t guessed = 0;
        ndpi_detection_giveup(module, flow, 1, &guessed);
      }
    }

    if (flow) ndpi_free(flow);
    if (src)  ndpi_free(src);
    if (dst)  ndpi_free(dst);
  }

  /* ---------- ANCHOR: feed the raw fuzz bytes verbatim through the generic
   * workflow, EXACTLY as the reference harness maps bytes->API, so the
   * recorded PoC remains a valid seed for this harness. ---------- */
  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL)
      return 0;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  if (bufferToFile("/tmp/fuzz.pcap", data, size) == 0) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
    if (pkts != NULL) {
      struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
      if (workflow != NULL) {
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
          uint8_t *packet_checked = malloc(header->caplen);
          if (packet_checked) {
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

  return 0;
}
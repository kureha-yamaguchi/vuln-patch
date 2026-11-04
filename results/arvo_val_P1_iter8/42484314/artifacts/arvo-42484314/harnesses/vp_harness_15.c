#include "reader_util.h"
#include "ndpi_api.h"
#include <pcap/pcap.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>

#include <stdlib.h>
#include <string.h>

/* Globals expected by reader_util.c */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

static struct ndpi_workflow_prefs *prefs_tun = NULL;
static struct ndpi_workflow_prefs *prefs_notun = NULL;

static struct ndpi_workflow_prefs *make_prefs(int decode_tunnels) {
  struct ndpi_workflow_prefs *p = calloc(sizeof(struct ndpi_workflow_prefs), 1);
  if (p == NULL) return NULL;
  p->decode_tunnels = decode_tunnels;
  p->num_roots = 16;
  p->max_ndpi_flows = 1024;
  p->quiet_mode = 1;
  return p;
}

static volatile size_t sink;

/*
 * Feed one captured packet to the workflow in an exact-sized heap buffer that
 * is released right after processing (the buffer lifetime that the HTTP
 * extra-packet path wrongly assumes outlives the packet). The returned
 * classification is then consumed through public naming/category APIs.
 */
static void feed_one(struct ndpi_workflow *workflow,
                     const struct pcap_pkthdr *header, const u_char *pkt) {
  uint8_t *buf = malloc(header->caplen ? header->caplen : 1);
  if (buf == NULL) return;
  memcpy(buf, pkt, header->caplen);
  ndpi_protocol ret = ndpi_workflow_process_packet(workflow, header, buf);
  free(buf);

  char *n1 = ndpi_get_proto_name(workflow->ndpi_struct, ret.app_protocol);
  char *n2 = ndpi_get_proto_name(workflow->ndpi_struct, ret.master_protocol);
  if (n1) sink += strlen(n1);
  if (n2) sink += strlen(n2);
  sink += (size_t)ndpi_get_proto_category(workflow->ndpi_struct, ret);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;

  if (size == 0) return 0;

  if (prefs_tun == NULL) {
    prefs_tun = make_prefs(1);
    prefs_notun = make_prefs(0);
    if (prefs_tun == NULL || prefs_notun == NULL) return 0;
  }

  /* Mode selector taken from the last byte, without touching the pcap bytes. */
  uint8_t mode = data[size - 1];
  int replay_twice = (mode & 0x01) != 0;   /* re-enter extra-packet path */
  struct ndpi_workflow_prefs *prefs = (mode & 0x02) ? prefs_notun : prefs_tun;

  /* In-memory pcap: same bytes the reference harness writes to a file. */
  FILE *fp = fmemopen((void *)data, size, "rb");
  if (fp == NULL) return 0;
  pcap_t *pkts = pcap_fopen_offline(fp, errbuf);
  if (pkts == NULL) {
    fclose(fp);
    return 0;
  }

  struct ndpi_workflow *workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) {
    pcap_close(pkts);
    return 0;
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

  unsigned npkts = 0;
  r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0 && npkts < 4096) {
    feed_one(workflow, header, pkt);
    if (replay_twice) {
      /* Same segment again in a fresh buffer: the flow still carries line
         pointers into the buffer just freed, and the HTTP extra-packet
         dissector gets another chance to re-read them. */
      feed_one(workflow, header, pkt);
    }
    npkts++;
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts); /* also closes fp */
  return 0;
}
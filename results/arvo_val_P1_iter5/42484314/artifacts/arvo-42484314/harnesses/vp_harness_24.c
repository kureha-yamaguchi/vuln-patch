#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>

#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

/* Globals expected by reader_util.c (mirror the reference harness). */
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

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  pcap_t *pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL)
      return 1;
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /*
   * NEW ROUTE (H2): exercise the Ookla LRU-cache public API directly, which
   * no accepted harness touches. ndpi_check_http_tcp's ookla_found branch
   * populates ndpi_struct->ookla_cache keyed by the IP; here we drive the
   * same cache primitives (ndpi_lru_cache_init / ndpi_lru_add_to_cache /
   * ndpi_lru_find_cache) over our own cache object, with keys and values
   * carved straight from the fuzz bytes so libFuzzer owns the full range.
   * This runs BEFORE the pcap replay so it executes even on a fixed build.
   */
  {
    struct ndpi_lru_cache *cache = ndpi_lru_cache_init(1024);
    if (cache != NULL) {
      size_t i;
      /* Feed a handful of key/value pairs carved from the input. */
      for (i = 0; i + 6 <= Size && i < 64; i += 6) {
        u_int32_t key = ((u_int32_t)Data[i] << 24) |
                        ((u_int32_t)Data[i + 1] << 16) |
                        ((u_int32_t)Data[i + 2] << 8) |
                        ((u_int32_t)Data[i + 3]);
        u_int16_t val = ((u_int16_t)Data[i + 4] << 8) | (u_int16_t)Data[i + 5];
        ndpi_lru_add_to_cache(cache, key, val);

        /* Metamorphic oracle: a value we just stored must be findable, and
         * the value read back must match what we wrote. Any correct LRU
         * implementation preserves this for the most-recent insert. */
        u_int16_t out = 0;
        u_int8_t hit = ndpi_lru_find_cache(cache, key, &out, 0 /* don't clean */);
        if (hit && out != val) {
          fprintf(stderr,
                  "[oracle:lru_roundtrip] stored %u for key %u but read %u\n",
                  (unsigned)val, (unsigned)key, (unsigned)out);
          abort();
        }
      }
      ndpi_free(cache);
    }
  }

  /*
   * ANCHOR: replay the fuzz bytes as a pcap through the real reader exactly
   * as the reference harness does (same byte-to-API mapping so the recorded
   * PoC remains a valid seed). The fuzzer's mutations of the two-packet
   * Ookla flow (packet 2 == "<policy-file-request/>") steer execution into
   * ndpi_check_http_tcp's ookla_found path -> ndpi_int_http_add_connection
   * -> ndpi_http_check_content.
   */
  if (bufferToFile("/tmp/fuzz.pcap", Data, Size) != 0)
    return 0;

  pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
  if (pkts == NULL)
    return 0;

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

  return 0;
}
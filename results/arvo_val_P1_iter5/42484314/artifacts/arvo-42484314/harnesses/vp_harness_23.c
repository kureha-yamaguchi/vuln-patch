#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Globals required by reader_util.c (same as reference harness) */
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

  /* Keep the EXACT byte-to-API mapping of the reference harness: the raw
     fuzz bytes become a pcap file fed to the reader workflow. This keeps
     the recorded PoC valid as a seed and lets it reach the ookla/http
     extra-packet paths that read stale content_disposition_line. */
  if (bufferToFile("/tmp/fuzz.pcap", Data, Size) < 0)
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

  /* NEW ROUTE (H2 Ookla path): the ookla_found branch of ndpi_check_http_tcp
     lazily creates ndpi_struct->ookla_cache via ndpi_lru_cache_init and
     populates it with ndpi_lru_add_to_cache. Exercise that same LRU subsystem
     directly BEFORE driving the packets, so on the fixed build the fuzzer
     explores this cache machinery and the ookla handling independently of the
     UAF. These functions are not called by any accepted harness. */
  {
    /* Carve a key/value from the fuzz bytes so libFuzzer can steer it. */
    u_int32_t key = 0;
    if (Size >= 4) {
      key = ((u_int32_t)Data[0]) | ((u_int32_t)Data[1] << 8) |
            ((u_int32_t)Data[2] << 16) | ((u_int32_t)Data[3] << 24);
    }

    /* Mirror ndpi_check_http_tcp's lazy init of the ookla cache. The library
       owns ookla_cache after this; do not free it ourselves. */
    if (workflow->ndpi_struct->ookla_cache == NULL)
      workflow->ndpi_struct->ookla_cache = ndpi_lru_cache_init(1024);

    if (workflow->ndpi_struct->ookla_cache != NULL) {
      u_int16_t stored = (u_int16_t)(1 /* dummy, same value the ookla path uses */);
      ndpi_lru_add_to_cache(workflow->ndpi_struct->ookla_cache, key, stored);

      /* Metamorphic oracle: after inserting (key -> stored), an immediate
         lookup with the same key must either return the just-stored value or
         miss (LRU eviction is allowed). It must NOT return a *different*
         value for this key — any correct LRU with capacity 1024 and a single
         live insert satisfies this. No sanitizer checks this relation. */
      u_int16_t found_val = 0;
      u_int8_t hit = ndpi_lru_find_cache(workflow->ndpi_struct->ookla_cache,
                                         key, &found_val, 0 /* don't clean */);
      if (hit && found_val != stored) {
        fprintf(stderr,
                "[oracle:ookla-lru] key=%u inserted value=%u but lookup "
                "returned %u\n",
                key, (unsigned)stored, (unsigned)found_val);
        abort();
      }
    }
  }

  /* Drive the recorded PoC bytes through the full reader workflow, exactly as
     the reference harness does. This reaches ndpi_detection_process_packet ->
     ndpi_process_extra_packet -> ndpi_search_http_tcp_again -> the ookla and
     content paths in http.c. */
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
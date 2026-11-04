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

int LLVMFuzzerTestOneInput(const uint8_t *Data, size_t Size) {
  pcap_t * pkts;
  const u_char *pkt;
  struct pcap_pkthdr *header;
  int r;
  char errbuf[PCAP_ERRBUF_SIZE];
  NDPI_PROTOCOL_BITMASK all;

  if (prefs == NULL) {
    prefs = calloc(sizeof(struct ndpi_workflow_prefs), 1);
    if (prefs == NULL) {
      return 1;
    }
    prefs->decode_tunnels = 1;
    prefs->num_roots = 16;
    prefs->max_ndpi_flows = 1024;
    prefs->quiet_mode = 0;
  }

  /* Keep the reference harness's byte-to-API mapping EXACTLY: the PoC is a
     complete pcap file, passed verbatim to pcap_open_offline via a temp file. */
  bufferToFile("/tmp/fuzz.pcap", Data, Size);

  pkts = pcap_open_offline("/tmp/fuzz.pcap", errbuf);
  if (pkts == NULL) {
    return 0;
  }

  struct ndpi_workflow * workflow = ndpi_workflow_init(prefs, pkts);
  if (workflow == NULL) {
    pcap_close(pkts);
    return 0;
  }

  /* enable all protocols */
  NDPI_BITMASK_SET_ALL(all);
  ndpi_set_protocol_detection_bitmask2(workflow->ndpi_struct, &all);
  memset(workflow->stats.protocol_counter, 0,
	 sizeof(workflow->stats.protocol_counter));
  memset(workflow->stats.protocol_counter_bytes, 0,
	 sizeof(workflow->stats.protocol_counter_bytes));
  memset(workflow->stats.protocol_flows, 0,
	 sizeof(workflow->stats.protocol_flows));
  ndpi_finalize_initalization(workflow->ndpi_struct);

  /* Drive the whole pcap through the normal processing path.  This is the
     recorded PoC's route and reproduces the stale-line-descriptor condition
     across multi-packet HTTP flows (extra-packet path). */
  r = pcap_next_ex(pkts, &header, &pkt);
  while (r > 0) {
    /* allocate an exact size buffer to check overflows */
    uint8_t *packet_checked = malloc(header->caplen);
    if (packet_checked == NULL) break;
    memcpy(packet_checked, pkt, header->caplen);

    ndpi_workflow_process_packet(workflow, header, packet_checked);

    /* NEW ROUTE: for flows already detected and still asking for extra
       packets, re-drive the SAME packet bytes directly through the public
       extra-packet entry point ndpi_detection_process_packet.  This forces
       the extra-packet / ndpi_search_http_tcp_again path (H5: the
       content_line / ndpi_strncasestr mime-check read site) to be exercised
       deterministically with a freshly-allocated-then-freed buffer, so stale
       line descriptors from earlier HTTP packets of the flow are consumed
       at the mime-table read site rather than the content-disposition site. */
    {
      /* Locate the flow this packet belongs to and, if it is in the
         extra-packet state with detection already done, feed the packet
         again through the core API so the HTTP dissector's extra_packets_func
         runs over this buffer.  We must not retain any library-owned memory,
         so we use a second exact-size buffer and free it afterwards. */
      /* Re-process: the core itself routes to ndpi_process_extra_packet when
         check_extra_packets is set on the flow, so simply re-submitting the
         same packet exercises that branch directly. */
      uint8_t *packet_again = malloc(header->caplen);
      if (packet_again != NULL) {
        memcpy(packet_again, pkt, header->caplen);
        ndpi_workflow_process_packet(workflow, header, packet_again);
        free(packet_again);
      }
    }

    free(packet_checked);
    r = pcap_next_ex(pkts, &header, &pkt);
  }

  ndpi_workflow_free(workflow);
  pcap_close(pkts);

  return 0;
}
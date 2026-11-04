#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src;
static struct ndpi_id_struct *g_dst;

/* Build an IPv4 + UDP header prefix for a DNS query to port 53.
   payload (DNS message body) is appended after the UDP header. */
static size_t build_packet(uint8_t *pkt, size_t pktcap,
                           const uint8_t *dnsbody, size_t dnslen) {
  const size_t iphl = 20, udphl = 8;
  if (iphl + udphl + dnslen > pktcap) dnslen = pktcap - iphl - udphl;
  size_t total = iphl + udphl + dnslen;

  memset(pkt, 0, iphl + udphl);

  /* IPv4 header */
  pkt[0] = 0x45;                 /* version 4, ihl 5 */
  pkt[1] = 0x00;                 /* tos */
  pkt[2] = (total >> 8) & 0xff;  /* total length */
  pkt[3] = total & 0xff;
  pkt[4] = 0; pkt[5] = 0;        /* id */
  pkt[6] = 0; pkt[7] = 0;        /* flags/frag */
  pkt[8] = 64;                   /* ttl */
  pkt[9] = 17;                   /* protocol = UDP */
  pkt[10] = 0; pkt[11] = 0;      /* checksum (ignored) */
  /* src ip */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst ip */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* UDP header */
  uint8_t *udp = pkt + iphl;
  udp[0] = 0xc0; udp[1] = 0x00;        /* src port 49152 */
  udp[2] = 0x00; udp[3] = 0x35;        /* dst port 53 -> DNS */
  size_t ulen = udphl + dnslen;
  udp[4] = (ulen >> 8) & 0xff;         /* udp length */
  udp[5] = ulen & 0xff;
  udp[6] = 0; udp[7] = 0;              /* checksum */

  if (dnslen) memcpy(pkt + iphl + udphl, dnsbody, dnslen);
  return total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    g_src = ndpi_malloc(SIZEOF_ID_STRUCT);
    g_dst = ndpi_malloc(SIZEOF_ID_STRUCT);
  }

  /* Need at least the 12-byte DNS header plus at least 1 label byte. */
  if (size < 4) return 0;

  /* Build a DNS message body:
     - fixed 12-byte header: flags=0x0000 (query), num_queries=1,
       num_answers=0, authority_rrs=0, additional_rrs=0  -> passes query branch
     - the remaining fuzz bytes become the question section (labels),
       where label-length prefixes and label bytes are attacker-controlled.
     This drives the host_server_name extraction loop in ndpi_search_dns (H4). */

  uint8_t dnsbody[1500];
  size_t bo = 0;

  /* transaction id (2) - carve from fuzz */
  dnsbody[bo++] = data[0];
  dnsbody[bo++] = data[1];
  /* flags (2) = 0x0000 query */
  dnsbody[bo++] = 0x00;
  dnsbody[bo++] = 0x00;
  /* num_queries (2) = 1 */
  dnsbody[bo++] = 0x00;
  dnsbody[bo++] = 0x01;
  /* num_answers (2) = 0 */
  dnsbody[bo++] = 0x00;
  dnsbody[bo++] = 0x00;
  /* authority_rrs (2) = 0 */
  dnsbody[bo++] = 0x00;
  dnsbody[bo++] = 0x00;
  /* additional_rrs (2) = 0 */
  dnsbody[bo++] = 0x00;
  dnsbody[bo++] = 0x00;

  /* Append the remaining fuzz bytes as the question / label region.
     These carry the attacker-controlled label-length prefixes (cl) that
     drive the host-name extraction inner loop without clamping. */
  const uint8_t *rest = data + 2;
  size_t restlen = size - 2;
  size_t avail = sizeof(dnsbody) - bo;
  if (restlen > avail) restlen = avail;
  memcpy(dnsbody + bo, rest, restlen);
  bo += restlen;

  /* Build full packet twice into two separate buffers so we can run two
     independent flows on identical input for the determinism oracle. */
  uint8_t pkt1[1600];
  size_t plen1 = build_packet(pkt1, sizeof(pkt1), dnsbody, bo);

  /* ---- Flow 1: primary route (anchors the known crash site via H4) ---- */
  struct ndpi_flow_struct *flow1 = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (!flow1) return 0;
  memset(flow1, 0, SIZEOF_FLOW_STRUCT);
  memset(g_src, 0, SIZEOF_ID_STRUCT);
  memset(g_dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, flow1, pkt1, (unsigned short)plen1,
                                0, g_src, g_dst);

  /* capture extracted host name length from flow1 */
  size_t hlen1 = strlen((const char *)flow1->host_server_name);

  /* NEW ROUTE: drive ndpi_detection_giveup, which was not the entry taken by
     the plain reference harness post-process; exercises guess/category paths. */
  u_int8_t guessed = 0;
  ndpi_detection_giveup(ndpi_info_mod, flow1, 1, &guessed);

  /* ---- Flow 2: identical input, fresh flow, for determinism oracle ---- */
  struct ndpi_flow_struct *flow2 = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (flow2) {
    memset(flow2, 0, SIZEOF_FLOW_STRUCT);
    memset(g_src, 0, SIZEOF_ID_STRUCT);
    memset(g_dst, 0, SIZEOF_ID_STRUCT);

    uint8_t pkt2[1600];
    size_t plen2 = build_packet(pkt2, sizeof(pkt2), dnsbody, bo);

    ndpi_detection_process_packet(ndpi_info_mod, flow2, pkt2,
                                  (unsigned short)plen2, 0, g_src, g_dst);

    size_t hlen2 = strlen((const char *)flow2->host_server_name);

    /* Oracle: the DNS host-name extraction loop is a pure function of the
       packet bytes. Two fresh flows fed byte-identical input MUST extract
       the same host_server_name. Any divergence signals state leakage or
       OOB-driven nondeterminism in the extraction loop. */
    if (hlen1 == hlen2) {
      if (hlen1 > 0 &&
          memcmp(flow1->host_server_name, flow2->host_server_name, hlen1) != 0) {
        fprintf(stderr,
                "[oracle:dns_hostname_nondeterministic] same length (%zu) "
                "but differing bytes between two identical-input flows\n",
                hlen1);
        abort();
      }
    } else {
      fprintf(stderr,
              "[oracle:dns_hostname_len_mismatch] identical input yielded "
              "different host_server_name lengths: %zu vs %zu\n",
              hlen1, hlen2);
      abort();
    }

    ndpi_free_flow(flow2);
  }

  ndpi_free_flow(flow1);
  return 0;
}
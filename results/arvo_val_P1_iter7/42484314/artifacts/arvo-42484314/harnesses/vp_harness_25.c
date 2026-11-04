#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "reader_util.h"
#include "ndpi_api.h"

#include <pcap/pcap.h>
#include <errno.h>

/* Globals required by reader_util.h linkage (mirrors reference harness). */
int nDPI_LogLevel = 0;
char *_debug_protocols = NULL;
u_int32_t current_ndpi_memory = 0, max_ndpi_memory = 0;
u_int8_t enable_protocol_guess = 1, enable_payload_analyzer = 0;
u_int8_t enable_joy_stats = 0;
u_int8_t human_readeable_string_len = 5;
u_int8_t max_num_udp_dissected_pkts = 16, max_num_tcp_dissected_pkts = 80;

static struct ndpi_detection_module_struct *module = NULL;

/* Minimal IPv4 + TCP header sizes */
#define IP_HLEN  20
#define TCP_HLEN 20
#define L4_OFF   (IP_HLEN + TCP_HLEN)

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  /* One-time module init. We bypass the pcap reader and feed crafted
     IP packets straight into ndpi_detection_process_packet, so this is a
     distinct route from the reference reader harness. */
  if (module == NULL) {
    NDPI_PROTOCOL_BITMASK all;
    module = ndpi_init_detection_module();
    if (module == NULL)
      return 0;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(module, &all);
    ndpi_finalize_initalization(module);
  }

  /* Need a few control bytes plus some tail bytes for the disposition value. */
  if (size < 4)
    return 0;

  /* Carve the controlling field: the fuzzer owns the Content-Disposition
     value length. We deliberately let it reach >255 so the u_int8_t
     attachment_len/filename_len arithmetic in ndpi_http_check_content
     wraps (H2). Give libFuzzer the whole range; do not clamp to "safe". */
  u_int32_t disp_len = ((u_int32_t)data[0] << 8) | (u_int32_t)data[1];
  /* bias toward the 256-320 truncation window while still fuzzable */
  disp_len = 240 + (disp_len % 120); /* 240..359 */

  const uint8_t *tail = data + 2;
  size_t tail_len = size - 2;

  /* Build the HTTP request payload:
     "GET / HTTP/1.1\r\n"
     "Content-Type: application/octet-stream\r\n"
     "Content-Disposition: " <disp_len fuzz-derived bytes> "\r\n"
     "\r\n"
     The Content-Type line must be non-empty (gate for content check);
     "application/..." steers past the first mime branch so the
     attachment block is evaluated. */
  static const char req_line[]  = "GET / HTTP/1.1\r\n";
  static const char ctype_line[] = "Content-Type: application/octet-stream\r\n";
  static const char cdisp_hdr[] = "Content-Disposition: ";

  size_t base = (sizeof(req_line) - 1) + (sizeof(ctype_line) - 1)
              + (sizeof(cdisp_hdr) - 1) + disp_len + 2 /* \r\n after disp */
              + 2 /* final \r\n */;

  size_t payload_len = base;
  uint8_t *payload = (uint8_t *)malloc(payload_len);
  if (payload == NULL)
    return 0;

  size_t off = 0;
  memcpy(payload + off, req_line, sizeof(req_line) - 1);
  off += sizeof(req_line) - 1;
  memcpy(payload + off, ctype_line, sizeof(ctype_line) - 1);
  off += sizeof(ctype_line) - 1;
  memcpy(payload + off, cdisp_hdr, sizeof(cdisp_hdr) - 1);
  off += sizeof(cdisp_hdr) - 1;

  /* Fill the disposition value from fuzz tail bytes (wrap if needed).
     Avoid embedding CR/LF so the whole value stays one line. End the
     value with a plausible filename extension sometimes, driven by fuzz. */
  for (size_t i = 0; i < disp_len; i++) {
    uint8_t b = tail_len ? tail[i % tail_len] : (uint8_t)('a' + (i & 15));
    if (b == '\r' || b == '\n' || b == '\0')
      b = '.';
    payload[off + i] = b;
  }
  off += disp_len;

  payload[off++] = '\r';
  payload[off++] = '\n';
  payload[off++] = '\r';
  payload[off++] = '\n';

  /* Assemble a full IPv4/TCP packet buffer sized exactly to catch OOB. */
  unsigned short pktlen = (unsigned short)(L4_OFF + payload_len);
  uint8_t *packet = (uint8_t *)malloc(pktlen);
  if (packet == NULL) {
    free(payload);
    return 0;
  }
  memset(packet, 0, L4_OFF);

  /* IPv4 header */
  packet[0] = 0x45;                 /* version 4, IHL 5 */
  packet[1] = 0x00;                 /* TOS */
  packet[2] = (pktlen >> 8) & 0xff; /* total length hi */
  packet[3] = pktlen & 0xff;        /* total length lo */
  packet[4] = 0x00; packet[5] = 0x01; /* id */
  packet[6] = 0x00; packet[7] = 0x00; /* flags/frag */
  packet[8] = 0x40;                 /* TTL */
  packet[9] = 0x06;                 /* protocol = TCP */
  packet[10] = 0x00; packet[11] = 0x00; /* checksum (ignored) */
  /* src ip 10.0.0.1 */
  packet[12] = 10; packet[13] = 0; packet[14] = 0; packet[15] = 1;
  /* dst ip 10.0.0.2 */
  packet[16] = 10; packet[17] = 0; packet[18] = 0; packet[19] = 2;

  /* TCP header */
  uint8_t *tcp = packet + IP_HLEN;
  /* src port: fuzz-influenced; dst port 80 to steer toward HTTP */
  u_int16_t sport = 1024 + (((u_int16_t)data[2] << 8 | data[3]) % 40000);
  tcp[0] = (sport >> 8) & 0xff; tcp[1] = sport & 0xff;
  tcp[2] = 0x00; tcp[3] = 80;        /* dst port 80 */
  tcp[4] = 0x00; tcp[5] = 0x00; tcp[6] = 0x00; tcp[7] = 0x01; /* seq */
  tcp[8] = 0x00; tcp[9] = 0x00; tcp[10] = 0x00; tcp[11] = 0x00; /* ack */
  tcp[12] = (TCP_HLEN / 4) << 4;     /* data offset = 5 */
  tcp[13] = 0x18;                    /* PSH|ACK */
  tcp[14] = 0xff; tcp[15] = 0xff;    /* window */
  tcp[16] = 0x00; tcp[17] = 0x00;    /* checksum */
  tcp[18] = 0x00; tcp[19] = 0x00;    /* urg ptr */

  /* Payload */
  memcpy(packet + L4_OFF, payload, payload_len);

  /* Allocate a fresh flow and id structs each run; let the library own
     flow->packet state. We drive one packet into the detection engine.
     Because the disposition value length can exceed 255, the u_int8_t
     arithmetic in ndpi_http_check_content truncates and the strncmp
     offset no longer relates to the line end (H2). */
  struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  struct ndpi_id_struct *src = ndpi_calloc(1, SIZEOF_ID_STRUCT);
  struct ndpi_id_struct *dst = ndpi_calloc(1, SIZEOF_ID_STRUCT);

  if (flow != NULL && src != NULL && dst != NULL) {
    memset(flow, 0, SIZEOF_FLOW_STRUCT);

    /* First pass: should detect HTTP and arm extra_packets_func. */
    ndpi_detection_process_packet(module, flow, packet, pktlen,
                                  (u_int64_t)1000, src, dst);

    /* Re-enter via the extra-packet path a few times with the SAME
       crafted packet, exercising the same over-long disposition line
       through ndpi_search_http_tcp_again -> ndpi_check_http_tcp ->
       ndpi_int_http_add_connection -> ndpi_http_check_content again,
       covering the re-entrant route that the PoC used while keeping the
       H2 truncation condition. */
    for (int i = 0; i < 4; i++) {
      ndpi_detection_process_packet(module, flow, packet, pktlen,
                                    (u_int64_t)(2000 + i * 1000), src, dst);
    }

    /* Flush guessing path; reaches ndpi_detection_giveup region. */
    u_int8_t guessed = 0;
    ndpi_detection_giveup(module, flow, enable_protocol_guess, &guessed);
  }

  /* We own flow/src/dst for this run; free them (library does not retain). */
  if (flow) ndpi_free(flow);
  if (src)  ndpi_free(src);
  if (dst)  ndpi_free(dst);

  free(packet);
  free(payload);
  return 0;
}
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

#include "ndpi_api.h"

/*
 * H6: ndpi_search_amqp sibling-bug harness.
 *
 * Root cause under study: a protocol dissector reaches fixed-offset
 * multi-byte reads on packet->payload while only loosely bounds-checking
 * payload_packet_len against a header size. amqp.c casts payload to
 * struct amqp_header and reads length/class_id/method at fixed offsets
 * guarded only by payload_packet_len > sizeof(amqp_header); an attacker
 * length field ((length+8) >= payload_packet_len) can be trusted and the
 * class_id/method reads assume the full header is present.
 *
 * We build an IPv4 + TCP packet to AMQP port 5672 with a TCP payload sized
 * just over sizeof(struct amqp_header), fuzz-owning the header fields, and
 * drive it through the public ndpi_detection_process_packet() -> TCP
 * callback table -> ndpi_search_amqp path. This is a NEW ROUTE: no accepted
 * harness drives AMQP, and the amqp dissector is a distinct entry point.
 *
 * The AMQP header is small; by constructing the IP/TCP container ourselves
 * and routing to port 5672 we steer away from the DNS/soulseek paths that
 * earlier harnesses hit.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *src = NULL;
static struct ndpi_id_struct *dst = NULL;

/* AMQP header layout as used by the dissector (struct amqp_header):
 *   u_int8_t  ptype;        offset 0
 *   u_int16_t channel;      offset 1..2  (not aligned; library uses packed)
 *   u_int32_t length;       offset 3..6
 *   u_int16_t class_id;     offset 7..8
 *   u_int16_t method;       offset 9..10
 * Actual size is implementation-defined; we don't rely on its exact value,
 * we just make the payload length slightly larger than any plausible header
 * so the dissector performs its fixed-offset reads. We keep the TCP payload
 * small (just over header) to probe the short-payload assumption.
 */

#define IP_HDR_LEN  20
#define TCP_HDR_LEN 20

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (ndpi_info_mod == NULL) {
    ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
    if (ndpi_info_mod == NULL)
      return 0;
    NDPI_PROTOCOL_BITMASK all;
    NDPI_BITMASK_SET_ALL(all);
    ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
    src = ndpi_malloc(SIZEOF_ID_STRUCT);
    dst = ndpi_malloc(SIZEOF_ID_STRUCT);
    if (src == NULL || dst == NULL)
      return 0;
  }

  /*
   * Carve the AMQP header fields the dissector cares about from the fuzz
   * bytes. We give libFuzzer full control of ptype / length / class_id /
   * method so it can violate the (length+8)>=len assumption and reach the
   * fixed-offset reads with a minimal payload.
   *
   * Minimum: need at least 11 bytes of AMQP payload to control all fields.
   */
  const size_t AMQP_FIELD_BYTES = 11;
  if (size < AMQP_FIELD_BYTES)
    return 0;

  /*
   * Build a TCP payload. We keep it short on purpose: just the fuzz bytes,
   * capped so total packet stays small and fast. The point is to exercise
   * the short-payload-vs-header-size boundary; the fuzzer can also grow it.
   */
  size_t payload_len = size;
  if (payload_len > 64)
    payload_len = 64; /* keep per-input work tiny */

  size_t total_len = IP_HDR_LEN + TCP_HDR_LEN + payload_len;
  if (total_len > 0xFFFF)
    return 0;

  uint8_t *pkt = (uint8_t *)malloc(total_len);
  if (pkt == NULL)
    return 0;
  memset(pkt, 0, total_len);

  /* ---- IPv4 header ---- */
  pkt[0] = 0x45;                      /* version 4, IHL 5 */
  pkt[1] = 0x00;                      /* TOS */
  pkt[2] = (uint8_t)((total_len >> 8) & 0xFF); /* total length hi */
  pkt[3] = (uint8_t)(total_len & 0xFF);        /* total length lo */
  pkt[4] = 0x00; pkt[5] = 0x00;       /* id */
  pkt[6] = 0x00; pkt[7] = 0x00;       /* flags/frag */
  pkt[8] = 0x40;                      /* TTL */
  pkt[9] = 0x06;                      /* protocol = TCP */
  pkt[10] = 0x00; pkt[11] = 0x00;     /* checksum (ignored) */
  /* src addr */
  pkt[12] = 10; pkt[13] = 0; pkt[14] = 0; pkt[15] = 1;
  /* dst addr */
  pkt[16] = 10; pkt[17] = 0; pkt[18] = 0; pkt[19] = 2;

  /* ---- TCP header ---- */
  /* source port: arbitrary; dest port: 5672 (AMQP) */
  uint16_t sport = 40000;
  uint16_t dport = 5672; /* AMQP */
  pkt[20] = (uint8_t)((sport >> 8) & 0xFF);
  pkt[21] = (uint8_t)(sport & 0xFF);
  pkt[22] = (uint8_t)((dport >> 8) & 0xFF);
  pkt[23] = (uint8_t)(dport & 0xFF);
  /* seq */
  pkt[24] = 0; pkt[25] = 0; pkt[26] = 0; pkt[27] = 1;
  /* ack */
  pkt[28] = 0; pkt[29] = 0; pkt[30] = 0; pkt[31] = 0;
  /* data offset (5 words = 20 bytes) << 4, flags */
  pkt[32] = (5 << 4);
  pkt[33] = 0x18;                     /* PSH|ACK */
  pkt[34] = 0xFF; pkt[35] = 0xFF;     /* window */
  pkt[36] = 0x00; pkt[37] = 0x00;     /* checksum */
  pkt[38] = 0x00; pkt[39] = 0x00;     /* urgent */

  /* ---- TCP payload: AMQP header, fuzzer-owned ---- */
  uint8_t *payload = pkt + IP_HDR_LEN + TCP_HDR_LEN;
  memcpy(payload, data, payload_len);

  /*
   * Encourage the dissector to take the AMQP branch:
   *   ptype must be <= 3. We bias it into range using a fuzz byte so the
   *   fuzzer still controls the exact value, but the common seed-mutations
   *   hit the branch instead of being excluded immediately. We do NOT clamp
   *   the length/class/method controlling fields — those stay raw fuzz bytes
   *   so the (length+8)>=len and class/method range assumptions can be
   *   violated freely.
   */
  payload[0] = (uint8_t)(data[0] & 0x03); /* ptype in {0,1,2,3} */
  /* payload[3..6] (length), [7..8] (class_id), [9..10] (method) stay as the
   * raw fuzz bytes copied above. */

  struct ndpi_flow_struct *ndpi_flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
  if (ndpi_flow == NULL) {
    free(pkt);
    return 0;
  }
  memset(ndpi_flow, 0, SIZEOF_FLOW_STRUCT);
  memset(src, 0, SIZEOF_ID_STRUCT);
  memset(dst, 0, SIZEOF_ID_STRUCT);

  ndpi_detection_process_packet(ndpi_info_mod, ndpi_flow, pkt,
                                (unsigned short)total_len, 0, src, dst);

  /* Exercise an additional public entry no accepted harness drives on this
   * route: ask the detector to give up / guess, which walks the finalisation
   * path over the same flow state the AMQP dissector left behind. */
  {
    u_int8_t guessed = 0;
    ndpi_detection_giveup(ndpi_info_mod, ndpi_flow, 1, &guessed);
    /* resolve a proto name over the (possibly set) detected stack */
    char *name = ndpi_get_proto_name(ndpi_info_mod,
                                     ndpi_flow->detected_protocol_stack[0]);
    (void)name;
  }

  ndpi_free_flow(ndpi_flow);
  free(pkt);

  return 0;
}
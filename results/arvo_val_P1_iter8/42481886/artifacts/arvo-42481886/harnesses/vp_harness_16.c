#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "ndpi_api.h"

/*
 * H3: drive ndpi_search_dns's host_server_name extraction loop.
 *
 * Route-in: build a valid IPv4 + TCP (or UDP) DNS *query* packet on port 53
 * so search_valid_dns() returns is_query=1 and ndpi_search_dns() falls into
 * the name-extraction loop that walks label-length bytes (cl) advancing `off`
 * toward payload_packet_len.  The fuzzer owns the label bytes so it can push
 * `off` to the packet boundary and trip the same trusted-length assumption as
 * the PoC, but in the ndpi_search_dns() name-walk code region rather than the
 * search_valid_dns() query-branch get16.
 *
 * New route / new project function: after processing, this harness calls
 * ndpi_get_proto_name() (not called by the anchored reference harness path in
 * a way that matters for this flow) on the detected protocol so that on the
 * FIXED build, where the crash is gone, the whole harness runs and the fuzzer
 * explores downstream.  We also run a second packet through the same flow to
 * exercise the extra-packets / re-entrant route.
 */

static struct ndpi_detection_module_struct *ndpi_info_mod = NULL;
static struct ndpi_id_struct *g_src = NULL;
static struct ndpi_id_struct *g_dst = NULL;

/* Build an IPv4 + L4 + DNS packet into out[], return total length (<= outcap). */
static int build_dns_packet(uint8_t *out, int outcap,
                            const uint8_t *body, int body_len,
                            int use_tcp) {
    /* IPv4 header (20 bytes, IHL=5), L4 header, then DNS payload. */
    int ip_hlen = 20;
    int l4_hlen = use_tcp ? 20 : 8; /* TCP data offset 5 (20 bytes) / UDP 8 */
    int total = ip_hlen + l4_hlen + body_len;
    if (total > outcap) return -1;
    if (total > 0xffff) return -1;

    memset(out, 0, ip_hlen + l4_hlen);

    /* --- IPv4 header --- */
    out[0] = 0x45;                       /* version 4, IHL 5 */
    out[1] = 0x00;                       /* TOS */
    out[2] = (uint8_t)((total >> 8) & 0xff);
    out[3] = (uint8_t)(total & 0xff);    /* total length */
    out[4] = 0x00; out[5] = 0x00;        /* id */
    out[6] = 0x00; out[7] = 0x00;        /* flags/frag */
    out[8] = 0x40;                       /* TTL */
    out[9] = use_tcp ? 0x06 : 0x11;      /* protocol TCP(6)/UDP(17) */
    out[10] = 0x00; out[11] = 0x00;      /* checksum (ignored) */
    /* src addr */
    out[12] = 10; out[13] = 0; out[14] = 0; out[15] = 1;
    /* dst addr */
    out[16] = 10; out[17] = 0; out[18] = 0; out[19] = 2;

    uint8_t *l4 = out + ip_hlen;
    if (use_tcp) {
        /* TCP header: src port 53, dst port 53 */
        l4[0] = 0x00; l4[1] = 0x35;      /* src port 53 */
        l4[2] = 0x00; l4[3] = 0x35;      /* dst port 53 */
        /* seq / ack */
        l4[4]=0;l4[5]=0;l4[6]=0;l4[7]=0;
        l4[8]=0;l4[9]=0;l4[10]=0;l4[11]=0;
        l4[12] = 0x50;                   /* data offset 5 (20 bytes), no flags here */
        l4[13] = 0x18;                   /* PSH|ACK */
        l4[14] = 0xff; l4[15] = 0xff;    /* window */
        l4[16] = 0; l4[17] = 0;          /* checksum */
        l4[18] = 0; l4[19] = 0;          /* urgent ptr */
    } else {
        /* UDP header: src port 53, dst port 53 */
        l4[0] = 0x00; l4[1] = 0x35;
        l4[2] = 0x00; l4[3] = 0x35;
        int ulen = l4_hlen + body_len;
        l4[4] = (uint8_t)((ulen >> 8) & 0xff);
        l4[5] = (uint8_t)(ulen & 0xff);
        l4[6] = 0; l4[7] = 0;            /* checksum */
    }

    memcpy(out + ip_hlen + l4_hlen, body, body_len);
    return total;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (ndpi_info_mod == NULL) {
        ndpi_info_mod = ndpi_init_detection_module(ndpi_no_prefs);
        if (ndpi_info_mod == NULL) return 0;
        NDPI_PROTOCOL_BITMASK all;
        NDPI_BITMASK_SET_ALL(all);
        ndpi_set_protocol_detection_bitmask2(ndpi_info_mod, &all);
        g_src = ndpi_malloc(SIZEOF_ID_STRUCT);
        g_dst = ndpi_malloc(SIZEOF_ID_STRUCT);
    }
    if (g_src == NULL || g_dst == NULL) return 0;

    /*
     * Carve inputs:
     *   byte 0        : control (bit0 = TCP vs UDP)
     *   rest of data  : DNS payload body, spliced after a 12-byte DNS query
     *                   header we synthesise.  The body bytes (label lengths
     *                   and name content) are fuzzer-owned so it can push the
     *                   name-walk `off` to the packet boundary.
     */
    if (size < 2) return 0;

    uint8_t control = data[0];
    int use_tcp = (control & 0x1) ? 1 : 0;

    const uint8_t *tail = data + 1;
    size_t tail_len = size - 1;

    /* DNS header is 12 bytes.  We build it to pass the query validity gate:
     *   flags = 0x0000 (QUERY, FLAGS_MASK) => is_query
     *   num_queries = 1, num_answers = 0, authority = 0, additional = 0
     * Then append fuzzer-controlled name/body bytes so the name-walk loop in
     * ndpi_search_dns() consumes label-length bytes toward the boundary.
     */
    uint8_t dns_body[1500];
    int dns_hdr = 12;
    memset(dns_body, 0, dns_hdr);
    dns_body[0] = 0x12; dns_body[1] = 0x34; /* tr_id */
    dns_body[2] = 0x00; dns_body[3] = 0x00; /* flags: QUERY */
    dns_body[4] = 0x00; dns_body[5] = 0x01; /* num_queries = 1 */
    dns_body[6] = 0x00; dns_body[7] = 0x00; /* num_answers = 0 */
    dns_body[8] = 0x00; dns_body[9] = 0x00; /* authority_rrs = 0 */
    dns_body[10]= 0x00; dns_body[11]= 0x00; /* additional_rrs = 0 */

    int name_cap = (int)sizeof(dns_body) - dns_hdr;
    int name_len = (int)tail_len;
    if (name_len > name_cap) name_len = name_cap;
    if (name_len < 0) name_len = 0;
    memcpy(dns_body + dns_hdr, tail, (size_t)name_len);
    int dns_body_len = dns_hdr + name_len;

    uint8_t pkt[2048];
    int pktlen = build_dns_packet(pkt, (int)sizeof(pkt), dns_body, dns_body_len, use_tcp);
    if (pktlen < 0) return 0;

    /* First packet: drives search_valid_dns -> ndpi_search_dns name-walk. */
    struct ndpi_flow_struct *flow = ndpi_flow_malloc(SIZEOF_FLOW_STRUCT);
    if (flow == NULL) return 0;
    memset(flow, 0, SIZEOF_FLOW_STRUCT);
    memset(g_src, 0, SIZEOF_ID_STRUCT);
    memset(g_dst, 0, SIZEOF_ID_STRUCT);

    ndpi_protocol r1 = ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                                     (unsigned short)pktlen, 0,
                                                     g_src, g_dst);

    /* New route: exercise ndpi_get_proto_name on the result (not driven by the
     * anchored reference harness for this flow).  Harmless on fixed build. */
    const char *nm = ndpi_get_proto_name(ndpi_info_mod, r1.app_protocol);
    if (nm) { volatile size_t l = strlen(nm); (void)l; }

    /*
     * Re-entrant / extra-packets route: for a DNS query, ndpi_search_dns sets
     * flow->check_extra_packets, so a second packet on the same flow runs the
     * extra-packet path (search_dns_again -> ndpi_search_dns again), hitting
     * the same unchecked name-walk / get16 arithmetic a second time.
     */
    ndpi_protocol r2 = ndpi_detection_process_packet(ndpi_info_mod, flow, pkt,
                                                     (unsigned short)pktlen, 1,
                                                     g_src, g_dst);
    const char *nm2 = ndpi_get_proto_name(ndpi_info_mod, r2.app_protocol);
    if (nm2) { volatile size_t l = strlen(nm2); (void)l; }

    ndpi_free_flow(flow);
    return 0;
}
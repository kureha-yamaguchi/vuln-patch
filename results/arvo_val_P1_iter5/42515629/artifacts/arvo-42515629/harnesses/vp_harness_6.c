#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include <glib.h>

#include <epan/epan.h>
#include <epan/timestamp.h>
#include <epan/prefs.h>
#include <epan/epan_dissect.h>
#include <epan/tvbuff.h>
#include <epan/frame_data.h>
#include <wiretap/wtap.h>
#include <wsutil/privileges.h>

/* WTAP_ENCAP_ETHERNET for frame encap */
#ifndef WTAP_ENCAP_ETHERNET
#define WTAP_ENCAP_ETHERNET 1
#endif

static int           g_initialized = 0;
static epan_t       *g_epan        = NULL;

static const nstime_t *
fuzz_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
    static nstime_t empty;
    return &empty;
}

static epan_t *
fuzz_epan_new(void)
{
    static const struct packet_provider_funcs funcs = {
        fuzz_get_frame_ts,
        NULL,
        NULL,
        NULL
    };
    return epan_new(NULL, &funcs);
}

static void
fuzz_init_once(void)
{
    if (g_initialized)
        return;
    g_initialized = 1;

    init_process_policies();

    if (!epan_init(NULL, NULL, FALSE)) {
        /* nothing more we can do; mark initialised anyway */
        return;
    }

    /* Keep reassembly off so a single segment reaches the body dissector. */
    {
        char *errmsg = NULL;
        prefs_set_pref((char *)"tcp.desegment_tcp_streams:FALSE", &errmsg);
        g_free(errmsg);
        errmsg = NULL;
        prefs_set_pref((char *)"ip.defragment:FALSE", &errmsg);
        g_free(errmsg);
        errmsg = NULL;
        /* Make sure HTTP is allowed to look at any port / content-type. */
        prefs_apply_all();
    }

    timestamp_set_type(TS_RELATIVE);
    timestamp_set_precision(TS_PREC_AUTO);
    timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

    g_epan = fuzz_epan_new();
}

/* Append a 16-bit big-endian value to buf at *off. */
static void put16(guint8 *buf, size_t *off, guint16 v)
{
    buf[(*off)++] = (guint8)(v >> 8);
    buf[(*off)++] = (guint8)(v & 0xff);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fuzz_init_once();
    if (g_epan == NULL)
        return 0;

    /*
     * H3 route: build an Ethernet/IPv4/TCP frame to port 80 carrying an
     * HTTP POST whose body is 'application/x-www-form-urlencoded'. The
     * HTTP dissector routes the body through the media_type table into
     * dissect_form_urlencoded -> get_form_key_value -> get_utf_8_string,
     * exactly the region in the crash report, but via the HTTP carrier
     * instead of WSP/UDP.
     *
     * The fuzz bytes become the HTTP body (the key=value material with
     * '%XX' escapes), so the fuzzer owns the controlling fields: the
     * number/position of escapes, delimiters, and multi-byte UTF-8 lead
     * bytes that drive the decoded-length vs. span-length mismatch.
     */

    /* Body is the whole fuzz input. Keep room for the scaffold. */
    const uint8_t *body = data;
    size_t body_len = size;

    /* Clamp body so the whole frame stays reasonable and fast. */
    if (body_len > 2048)
        body_len = 2048;

    /* Build the HTTP request text with a Content-Length matching body_len. */
    char hdr[256];
    int hdr_len = snprintf(hdr, sizeof(hdr),
        "POST / HTTP/1.1\r\n"
        "Host: x\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        "Content-Length: %zu\r\n"
        "\r\n",
        body_len);
    if (hdr_len < 0)
        return 0;

    size_t http_len = (size_t)hdr_len + body_len;

    /* Ethernet(14) + IPv4(20) + TCP(20) = 54 byte prefix. */
    const size_t eth_len = 14;
    const size_t ip_len  = 20;
    const size_t tcp_len = 20;
    const size_t l4_prefix = eth_len + ip_len + tcp_len;

    size_t total = l4_prefix + http_len;
    if (total > 65535)
        return 0;

    guint8 *frame = (guint8 *)g_malloc0(total);
    size_t off = 0;

    /* ---- Ethernet header ---- */
    /* dst MAC */
    for (int i = 0; i < 6; i++) frame[off++] = 0x00;
    /* src MAC */
    for (int i = 0; i < 6; i++) frame[off++] = 0x00;
    /* EtherType = IPv4 (0x0800) */
    put16(frame, &off, 0x0800);

    /* ---- IPv4 header ---- */
    size_t ip_start = off;
    frame[off++] = 0x45;                /* version 4, IHL 5 */
    frame[off++] = 0x00;                /* DSCP/ECN */
    put16(frame, &off, (guint16)(ip_len + tcp_len + http_len)); /* total length */
    put16(frame, &off, 0x0000);        /* identification */
    put16(frame, &off, 0x4000);        /* flags: don't fragment */
    frame[off++] = 0x40;               /* TTL */
    frame[off++] = 0x06;               /* protocol = TCP */
    put16(frame, &off, 0x0000);        /* checksum (0 = don't verify in most builds) */
    /* src IP 10.0.0.1 */
    frame[off++] = 10; frame[off++] = 0; frame[off++] = 0; frame[off++] = 1;
    /* dst IP 10.0.0.2 */
    frame[off++] = 10; frame[off++] = 0; frame[off++] = 0; frame[off++] = 2;
    (void)ip_start;

    /* ---- TCP header ---- */
    put16(frame, &off, 0x3039);        /* src port 12345 */
    put16(frame, &off, 80);            /* dst port 80 -> HTTP */
    /* sequence number */
    frame[off++] = 0x00; frame[off++] = 0x00; frame[off++] = 0x00; frame[off++] = 0x01;
    /* ack number */
    frame[off++] = 0x00; frame[off++] = 0x00; frame[off++] = 0x00; frame[off++] = 0x00;
    frame[off++] = 0x50;               /* data offset 5 (20 bytes), reserved */
    frame[off++] = 0x18;               /* flags PSH+ACK */
    put16(frame, &off, 0xffff);        /* window */
    put16(frame, &off, 0x0000);        /* checksum */
    put16(frame, &off, 0x0000);        /* urgent pointer */

    /* ---- HTTP payload ---- */
    memcpy(frame + off, hdr, (size_t)hdr_len);
    off += (size_t)hdr_len;
    if (body_len > 0) {
        memcpy(frame + off, body, body_len);
        off += body_len;
    }

    /* Dissect the whole frame as Ethernet. */
    {
        wtap_rec rec;
        frame_data fdlocal;
        tvbuff_t *tvb;
        epan_dissect_t *edt;

        memset(&rec, 0, sizeof(rec));
        rec.rec_type = REC_TYPE_PACKET;
        rec.presence_flags = WTAP_HAS_TS | WTAP_HAS_CAP_LEN;
        rec.ts.secs = 0;
        rec.ts.nsecs = 0;
        rec.rec_header.packet_header.caplen = (guint32)total;
        rec.rec_header.packet_header.len    = (guint32)total;
        rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

        frame_data_init(&fdlocal, 1, &rec, /*offset*/0, /*cum_bytes*/0);

        edt = epan_dissect_new(g_epan, TRUE, TRUE);

        tvb = tvb_new_real_data(frame, (guint)total, (gint)total);

        epan_dissect_run(edt, WTAP_FILE_TYPE_SUBTYPE_PCAP, &rec,
                         tvb, &fdlocal, NULL);

        epan_dissect_free(edt);
        frame_data_destroy(&fdlocal);
        tvb_free(tvb);
    }

    g_free(frame);
    return 0;
}
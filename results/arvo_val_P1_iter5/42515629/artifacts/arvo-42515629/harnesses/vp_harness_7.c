#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include <glib.h>

#include <epan/epan.h>
#include <wsutil/privileges.h>
#include <wiretap/wtap.h>
#include <epan/timestamp.h>
#include <epan/prefs.h>
#include <epan/epan_dissect.h>
#include <epan/tvbuff.h>
#include <epan/frame_data.h>

/*
 * H3: drive dissect_form_urlencoded via an HTTP body over TCP rather than WSP.
 *
 * We build a real frame: Ethernet / IPv4 / TCP (dst port 80) carrying an
 * HTTP/1.1 POST request whose Content-Type is
 * application/x-www-form-urlencoded. The HTTP dissector routes the body to the
 * media_type table entry, which is dissect_form_urlencoded. That function
 * percent-decodes each 'x=%AA' span with get_form_key_value and then passes the
 * raw span length to get_utf_8_string -> the root-cause overread.
 *
 * The body bytes are OWNED by the fuzzer: we splice (data, size) in directly,
 * so mutation of the PoC steers the escapes/delimiters/UTF-8 lead bytes that
 * control the mismatch. The headers and Content-Length are fixed scaffold.
 */

static int   g_inited = 0;
static epan_t *g_epan = NULL;

static const nstime_t *
get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
make_epan(void)
{
	static const struct packet_provider_funcs funcs = {
		get_frame_ts, NULL, NULL, NULL
	};
	return epan_new(NULL, &funcs);
}

static void
ensure_init(void)
{
	if (g_inited)
		return;
	g_inited = 1;

	init_process_policies();

	if (!epan_init(NULL, NULL, FALSE)) {
		/* best effort; continue */
	}

	g_epan = make_epan();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);
}

/* 16-bit one's complement checksum helper */
static guint16
checksum16(const guint8 *p, size_t n, guint32 seed)
{
	guint32 sum = seed;
	size_t i;
	for (i = 0; i + 1 < n; i += 2)
		sum += (guint32)((p[i] << 8) | p[i + 1]);
	if (i < n)
		sum += (guint32)(p[i] << 8);
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (guint16)(~sum & 0xffff);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ensure_init();

	/* Keep per-input work bounded. */
	if (size > 4096)
		size = 4096;

	/* The fuzzer-owned body; this is the urlencoded payload. */
	const uint8_t *body = data;
	size_t body_len = size;

	/* Build the HTTP request headers (fixed scaffold). */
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
	if ((size_t)hdr_len >= sizeof(hdr))
		return 0;

	size_t http_len = (size_t)hdr_len + body_len;

	/* Headers: Ethernet(14) + IPv4(20) + TCP(20) */
	const size_t eth_len = 14;
	const size_t ip_len = 20;
	const size_t tcp_len = 20;
	size_t l4_total = tcp_len + http_len;      /* TCP header + payload */
	size_t ip_total = ip_len + l4_total;       /* IP header + rest     */
	size_t frame_len = eth_len + ip_total;

	if (ip_total > 0xffff)
		return 0;

	guint8 *frame = (guint8 *)g_malloc0(frame_len);
	size_t off = 0;

	/* ---- Ethernet ---- */
	/* dst MAC */
	memset(frame + off, 0x00, 6); off += 6;
	/* src MAC */
	memset(frame + off, 0x11, 6); off += 6;
	/* EtherType IPv4 */
	frame[off++] = 0x08;
	frame[off++] = 0x00;

	size_t ip_off = off;
	/* ---- IPv4 ---- */
	frame[off++] = 0x45;                         /* version/IHL */
	frame[off++] = 0x00;                         /* DSCP/ECN */
	frame[off++] = (guint8)((ip_total >> 8) & 0xff);
	frame[off++] = (guint8)(ip_total & 0xff);    /* total length */
	frame[off++] = 0x00; frame[off++] = 0x01;    /* id */
	frame[off++] = 0x40; frame[off++] = 0x00;    /* flags/frag (DF) */
	frame[off++] = 0x40;                         /* TTL */
	frame[off++] = 0x06;                         /* protocol = TCP */
	frame[off++] = 0x00; frame[off++] = 0x00;    /* checksum (filled below) */
	/* src IP 10.0.0.1 */
	frame[off++] = 10; frame[off++] = 0; frame[off++] = 0; frame[off++] = 1;
	/* dst IP 10.0.0.2 */
	frame[off++] = 10; frame[off++] = 0; frame[off++] = 0; frame[off++] = 2;

	/* IP header checksum */
	{
		guint16 csum = checksum16(frame + ip_off, ip_len, 0);
		frame[ip_off + 10] = (guint8)((csum >> 8) & 0xff);
		frame[ip_off + 11] = (guint8)(csum & 0xff);
	}

	size_t tcp_off = off;
	/* ---- TCP ---- */
	frame[off++] = 0xc0; frame[off++] = 0x00;    /* src port 49152 */
	frame[off++] = 0x00; frame[off++] = 0x50;    /* dst port 80 */
	/* seq */
	frame[off++] = 0x00; frame[off++] = 0x00; frame[off++] = 0x00; frame[off++] = 0x01;
	/* ack */
	frame[off++] = 0x00; frame[off++] = 0x00; frame[off++] = 0x00; frame[off++] = 0x00;
	frame[off++] = 0x50;                         /* data offset = 5 (20 bytes) */
	frame[off++] = 0x18;                         /* flags: PSH|ACK */
	frame[off++] = 0xff; frame[off++] = 0xff;    /* window */
	frame[off++] = 0x00; frame[off++] = 0x00;    /* checksum (left 0) */
	frame[off++] = 0x00; frame[off++] = 0x00;    /* urgent ptr */

	(void)tcp_off;

	/* ---- HTTP payload: headers then fuzzer-owned body ---- */
	memcpy(frame + off, hdr, (size_t)hdr_len);
	off += (size_t)hdr_len;
	if (body_len) {
		memcpy(frame + off, body, body_len);
		off += body_len;
	}

	/* Dissect the frame. */
	wtap_rec rec;
	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = WTAP_HAS_TS | WTAP_HAS_CAP_LEN;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)frame_len;
	rec.rec_header.packet_header.len = (guint32)frame_len;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

	frame_data fdata;
	memset(&fdata, 0, sizeof(fdata));
	frame_data_init(&fdata, 1, &rec, 0, 0);

	epan_dissect_t *edt = epan_dissect_new(g_epan, TRUE, TRUE);

	tvbuff_t *tvb = tvb_new_real_data(frame, (guint)frame_len, (guint)frame_len);

	epan_dissect_run(edt, WTAP_ENCAP_ETHERNET, &rec, tvb, &fdata, NULL);

	epan_dissect_free(edt);
	frame_data_destroy(&fdata);
	g_free(frame);

	return 0;
}
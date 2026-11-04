#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include <glib.h>

#include <epan/epan.h>
#include <ui/cmdarg_err.h>
#include <ui/failure_message.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>
#include <ui/version_info.h>
#include <wiretap/wtap.h>
#include <epan/color_filters.h>
#include <epan/timestamp.h>
#include <epan/prefs.h>
#include <epan/column.h>
#include <epan/column-info.h>
#include <epan/print.h>
#include <epan/epan_dissect.h>
#include <epan/disabled_protos.h>
#include <epan/packet.h>
#include <epan/proto.h>

/* ---- one-time init state ---- */
static int                g_inited = 0;
static epan_t            *g_epan   = NULL;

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
fuzz_cmdarg_err(const char *fmt, va_list ap)
{
	fprintf(stderr, "fuzz: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
}

static void
fuzz_cmdarg_err_cont(const char *fmt, va_list ap)
{
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
}

static int
fuzz_pref_set(const char *name, const char *value)
{
	char pref[4096];
	char *errmsg = NULL;
	prefs_set_pref_e ret;

	snprintf(pref, sizeof(pref), "%s:%s", name, value);
	ret = prefs_set_pref(pref, &errmsg);
	g_free(errmsg);
	return (ret == PREFS_SET_OK);
}

static int
do_init(void)
{
	static const struct report_message_routines report_routines = {
		failure_message,
		failure_message,
		open_failure_message,
		read_failure_message,
		write_failure_message,
		cfile_open_failure_message,
		cfile_dump_open_failure_message,
		cfile_read_failure_message,
		cfile_write_failure_message,
		cfile_close_failure_message
	};
	char *configuration_init_error;
	char *err_msg = NULL;

	cmdarg_err_init(fuzz_cmdarg_err, fuzz_cmdarg_err_cont);
	ws_log_init("fuzzshark", NULL);

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &report_routines);

	if (!wtap_init(FALSE)) {
		/* best-effort */
	}

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	epan_load_settings();

	/* Discourage reassembly/desegmentation so a single segment is dissected now. */
	fuzz_pref_set("tcp.desegment_tcp_streams", "FALSE");
	fuzz_pref_set("ip.defragment", "FALSE");
	fuzz_pref_set("ipv6.defragment", "FALSE");
	/* Make sure HTTP body dissection happens. */
	fuzz_pref_set("http.decompress_body", "FALSE");
	prefs_apply_all();

	g_epan = fuzz_epan_new();
	if (g_epan == NULL) {
		fprintf(stderr, "epan_new failed\n");
		return 0;
	}

	return 1;
}

/*
 * Build a complete Ethernet/IPv4/TCP frame carrying an HTTP POST whose body
 * is the fuzzer-owned urlencoded payload. We route the frame through the
 * real stack (WTAP_ENCAP_ETHERNET -> eth -> ip -> tcp -> http ->
 * media_type["application/x-www-form-urlencoded"] -> dissect_form_urlencoded).
 *
 * The HTTP headers (method line, Content-Type, Content-Length) are the fixed
 * scaffold; the body bytes come straight from (data, size) with no re-encoding,
 * so the recorded PoC's '%AA'-style escapes mutate freely here.
 */

static guint16
ip_checksum(const guint8 *buf, size_t len)
{
	guint32 sum = 0;
	size_t i;
	for (i = 0; i + 1 < len; i += 2)
		sum += (guint16)((buf[i] << 8) | buf[i + 1]);
	if (i < len)
		sum += (guint16)(buf[i] << 8);
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (guint16)(~sum);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_inited) {
		g_inited = 1;
		if (!do_init())
			return 0;
	}
	if (g_epan == NULL)
		return 0;

	/* Keep per-input work small; cap body size. */
	if (size > 2048)
		size = 2048;

	/* ---- Compose HTTP request ---- */
	char hdr[256];
	int hdr_len = snprintf(hdr, sizeof(hdr),
		"POST / HTTP/1.1\r\n"
		"Host: f\r\n"
		"Content-Type: application/x-www-form-urlencoded\r\n"
		"Content-Length: %u\r\n"
		"\r\n",
		(unsigned)size);
	if (hdr_len < 0 || (size_t)hdr_len >= sizeof(hdr))
		return 0;

	size_t http_len = (size_t)hdr_len + size;

	/* ---- Build L2/L3/L4 headers ---- */
	const size_t eth_len = 14;
	const size_t ip_len  = 20;
	const size_t tcp_len = 20;
	size_t frame_len = eth_len + ip_len + tcp_len + http_len;

	guint8 *frame = (guint8 *)g_malloc(frame_len);
	if (frame == NULL)
		return 0;
	memset(frame, 0, frame_len);

	guint8 *p = frame;

	/* Ethernet: dst, src, type=0x0800 (IPv4) */
	static const guint8 dmac[6] = { 0x00,0x11,0x22,0x33,0x44,0x55 };
	static const guint8 smac[6] = { 0x66,0x77,0x88,0x99,0xaa,0xbb };
	memcpy(p, dmac, 6); p += 6;
	memcpy(p, smac, 6); p += 6;
	p[0] = 0x08; p[1] = 0x00; p += 2;

	/* IPv4 header */
	guint8 *ip = p;
	size_t ip_total = ip_len + tcp_len + http_len;
	ip[0] = 0x45;                 /* version 4, IHL 5 */
	ip[1] = 0x00;                 /* DSCP/ECN */
	ip[2] = (guint8)((ip_total >> 8) & 0xff);
	ip[3] = (guint8)(ip_total & 0xff);
	ip[4] = 0x00; ip[5] = 0x01;   /* ID */
	ip[6] = 0x40; ip[7] = 0x00;   /* flags: DF, no frag */
	ip[8] = 0x40;                 /* TTL */
	ip[9] = 0x06;                 /* proto = TCP */
	ip[10] = 0x00; ip[11] = 0x00; /* checksum (fill below) */
	ip[12] = 10; ip[13] = 0; ip[14] = 0; ip[15] = 1;   /* src 10.0.0.1 */
	ip[16] = 10; ip[17] = 0; ip[18] = 0; ip[19] = 2;   /* dst 10.0.0.2 */
	{
		guint16 csum = ip_checksum(ip, ip_len);
		ip[10] = (guint8)((csum >> 8) & 0xff);
		ip[11] = (guint8)(csum & 0xff);
	}
	p += ip_len;

	/* TCP header: dst port 80 so HTTP dissector claims it */
	guint8 *tcp = p;
	tcp[0] = 0xc0; tcp[1] = 0x00;  /* src port 49152 */
	tcp[2] = 0x00; tcp[3] = 0x50;  /* dst port 80 (HTTP) */
	tcp[4] = 0x00; tcp[5] = 0x00; tcp[6] = 0x00; tcp[7] = 0x01; /* seq */
	tcp[8] = 0x00; tcp[9] = 0x00; tcp[10] = 0x00; tcp[11] = 0x00; /* ack */
	tcp[12] = 0x50;                /* data offset 5 (20 bytes), no options */
	tcp[13] = 0x18;                /* flags: PSH, ACK */
	tcp[14] = 0xff; tcp[15] = 0xff; /* window */
	tcp[16] = 0x00; tcp[17] = 0x00; /* checksum (left 0; TCP csum validation off by default) */
	tcp[18] = 0x00; tcp[19] = 0x00; /* urgent ptr */
	p += tcp_len;

	/* HTTP header scaffold */
	memcpy(p, hdr, (size_t)hdr_len);
	p += hdr_len;

	/* HTTP body: fuzzer-owned urlencoded payload, verbatim (no re-encoding). */
	if (size > 0)
		memcpy(p, data, size);
	p += size;

	/* ---- Dissect through the real pipeline ---- */
	epan_dissect_t *edt = epan_dissect_new(g_epan, TRUE, TRUE);
	if (edt == NULL) {
		g_free(frame);
		return 0;
	}

	wtap_rec rec;
	wtap_rec_init(&rec);
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)frame_len;
	rec.rec_header.packet_header.len = (guint32)frame_len;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

	frame_data fdata;
	frame_data_init(&fdata, 1, &rec, 0, 0);

	tvbuff_t *tvb = tvb_new_real_data(frame, (guint)frame_len, (guint)frame_len);

	epan_dissect_run(edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec, tvb, &fdata, NULL);

	epan_dissect_free(edt);
	frame_data_destroy(&fdata);
	wtap_rec_cleanup(&rec);
	tvb_free(tvb);
	g_free(frame);

	return 0;
}
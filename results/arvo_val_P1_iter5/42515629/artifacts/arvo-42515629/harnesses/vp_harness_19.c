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
#include <wiretap/wtap.h>
#include <epan/timestamp.h>
#include <epan/prefs.h>
#include <epan/epan_dissect.h>
#include <epan/tvbuff.h>
#include <epan/packet.h>
#include <epan/frame_data.h>

/*
 * H3 harness: reach dissect_form_urlencoded via the HTTP body path over TCP
 * rather than via WSP/UDP.
 *
 * Route: epan_dissect_run -> dissect_record -> dissect_frame -> ... -> TCP
 *        (port 80) -> HTTP dissector -> media_type table
 *        -> dissect_form_urlencoded -> get_utf_8_string
 *
 * We build a frame that carries an IPv4/TCP packet to port 80 containing an
 * HTTP/1.1 POST with Content-Type: application/x-www-form-urlencoded and a
 * fuzzer-owned body. The percent-decode vs raw-span length mismatch in
 * get_form_key_value / get_utf_8_string is the root cause we probe.
 *
 * The HTTP headers are the fixed scaffold; the fuzzer owns the body bytes,
 * which carry the controlling '%XX' escapes, '=' / '&' delimiters, and UTF-8
 * lead bytes that the root-cause statement identifies.
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int fuzz_initialized = 0;

static void
fuzzshark_cmdarg_err(const char *msg_format, va_list ap)
{
	fprintf(stderr, "oss-fuzzshark: ");
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static void
fuzzshark_cmdarg_err_cont(const char *msg_format, va_list ap)
{
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static const nstime_t *
fuzzshark_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
fuzzshark_epan_new(void)
{
	static const struct packet_provider_funcs funcs = {
		fuzzshark_get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
}

static int
fuzz_init_once(void)
{
	char *configuration_init_error;
	char *err_msg = NULL;

	static const struct report_message_routines fuzzshark_report_routines = {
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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("oss-fuzzshark", NULL);

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	if (!epan_load_settings()) {
		/* continue anyway */
	}

	/* Keep behaviour predictable: disable desegmentation/defragmentation */
	{
		char *errmsg = NULL;
		prefs_set_pref("ip.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("ipv6.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("tcp.desegment_tcp_streams:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("http.desegment_headers:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("http.desegment_body:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
	}
	prefs_apply_all();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	fuzz_epan = fuzzshark_epan_new();
	if (fuzz_epan == NULL)
		return 0;

	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	if (fuzz_edt == NULL)
		return 0;

	(void)err_msg;
	return 1;
}

/* Compute IPv4 header checksum */
static guint16
ip_checksum(const guint8 *buf, int len)
{
	guint32 sum = 0;
	int i;
	for (i = 0; i + 1 < len; i += 2) {
		sum += (guint16)((buf[i] << 8) | buf[i + 1]);
	}
	if (i < len)
		sum += (guint16)(buf[i] << 8);
	while (sum >> 16)
		sum = (sum & 0xffff) + (sum >> 16);
	return (guint16)(~sum);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!fuzz_initialized) {
		if (!fuzz_init_once()) {
			/* Can't initialise; nothing to do. */
			return 0;
		}
		fuzz_initialized = 1;
	}

	/*
	 * Build an Ethernet/IPv4/TCP frame to port 80 whose TCP payload is an
	 * HTTP POST with an x-www-form-urlencoded body supplied by the fuzzer.
	 *
	 * The HTTP headers are a fixed scaffold; the body (the fuzz bytes) is
	 * what drives get_form_key_value / get_utf_8_string. We do NOT clamp
	 * Content-Length or body contents to "safe" values.
	 */

	/* The HTTP request line + headers (scaffold). */
	static const char http_hdr_fmt[] =
		"POST / HTTP/1.1\r\n"
		"Host: x\r\n"
		"Content-Type: application/x-www-form-urlencoded\r\n"
		"Content-Length: %u\r\n"
		"\r\n";

	/* Body is the fuzz input verbatim (same bytes-to-API mapping: raw body). */
	const guint8 *body = data;
	guint body_len = (guint)size;

	/* Cap body so the whole frame stays reasonable and the fuzzer stays fast. */
	if (body_len > 4096)
		body_len = 4096;

	char hdr[160];
	int hdr_len = snprintf(hdr, sizeof(hdr), http_hdr_fmt, body_len);
	if (hdr_len < 0)
		return 0;
	if ((size_t)hdr_len >= sizeof(hdr))
		hdr_len = (int)sizeof(hdr) - 1;

	guint http_len = (guint)hdr_len + body_len;

	/* Layout offsets */
	const int eth_len = 14;
	const int ip_len = 20;
	const int tcp_len = 20;
	guint total = eth_len + ip_len + tcp_len + http_len;

	if (total > 65535)
		return 0;

	guint8 *frame = (guint8 *)g_malloc0(total);
	guint off = 0;

	/* --- Ethernet header --- */
	/* dst MAC */
	frame[off++] = 0x00; frame[off++] = 0x00; frame[off++] = 0x00;
	frame[off++] = 0x00; frame[off++] = 0x00; frame[off++] = 0x01;
	/* src MAC */
	frame[off++] = 0x00; frame[off++] = 0x00; frame[off++] = 0x00;
	frame[off++] = 0x00; frame[off++] = 0x00; frame[off++] = 0x02;
	/* EtherType = IPv4 */
	frame[off++] = 0x08; frame[off++] = 0x00;

	/* --- IPv4 header --- */
	guint ip_start = off;
	guint ip_payload = (guint)(tcp_len + http_len);
	frame[off++] = 0x45;                       /* version 4, IHL 5 */
	frame[off++] = 0x00;                       /* DSCP/ECN */
	frame[off++] = (guint8)(((ip_len + ip_payload) >> 8) & 0xff); /* total length hi */
	frame[off++] = (guint8)((ip_len + ip_payload) & 0xff);        /* total length lo */
	frame[off++] = 0x00; frame[off++] = 0x01;  /* identification */
	frame[off++] = 0x40; frame[off++] = 0x00;  /* flags (DF) + frag offset */
	frame[off++] = 0x40;                       /* TTL */
	frame[off++] = 0x06;                       /* protocol = TCP */
	frame[off++] = 0x00; frame[off++] = 0x00;  /* header checksum (fill later) */
	frame[off++] = 0x0a; frame[off++] = 0x00;  /* src IP 10.0.0.1 */
	frame[off++] = 0x00; frame[off++] = 0x01;
	frame[off++] = 0x0a; frame[off++] = 0x00;  /* dst IP 10.0.0.2 */
	frame[off++] = 0x00; frame[off++] = 0x02;
	/* IP checksum */
	{
		guint16 csum = ip_checksum(frame + ip_start, ip_len);
		frame[ip_start + 10] = (guint8)((csum >> 8) & 0xff);
		frame[ip_start + 11] = (guint8)(csum & 0xff);
	}

	/* --- TCP header --- */
	frame[off++] = 0xc0; frame[off++] = 0x00;  /* src port 49152 */
	frame[off++] = 0x00; frame[off++] = 0x50;  /* dst port 80 (HTTP) */
	frame[off++] = 0x00; frame[off++] = 0x00;  /* seq num */
	frame[off++] = 0x00; frame[off++] = 0x01;
	frame[off++] = 0x00; frame[off++] = 0x00;  /* ack num */
	frame[off++] = 0x00; frame[off++] = 0x00;
	frame[off++] = 0x50;                       /* data offset 5 (20 bytes) */
	frame[off++] = 0x18;                       /* flags PSH+ACK */
	frame[off++] = 0xff; frame[off++] = 0xff;  /* window */
	frame[off++] = 0x00; frame[off++] = 0x00;  /* checksum (not verified) */
	frame[off++] = 0x00; frame[off++] = 0x00;  /* urgent pointer */

	/* --- HTTP payload --- */
	memcpy(frame + off, hdr, (size_t)hdr_len);
	off += (guint)hdr_len;
	if (body_len > 0)
		memcpy(frame + off, body, body_len);
	off += body_len;

	/* Dissect the synthetic frame through the public API. */
	{
		wtap_rec rec;
		frame_data fdata;
		tvbuff_t *tvb;

		wtap_rec_init(&rec);
		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = 0;
		rec.ts.secs = 0;
		rec.ts.nsecs = 0;
		rec.rec_header.packet_header.caplen = total;
		rec.rec_header.packet_header.len = total;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

		frame_data_init(&fdata, 1, &rec, 0, 0);

		tvb = tvb_new_real_data(frame, total, total);

		epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_PCAP, &rec,
				 tvb, &fdata, NULL);

		epan_dissect_reset(fuzz_edt);
		frame_data_destroy(&fdata);
		tvb_free(tvb);
		wtap_rec_cleanup(&rec);
	}

	g_free(frame);
	return 0;
}
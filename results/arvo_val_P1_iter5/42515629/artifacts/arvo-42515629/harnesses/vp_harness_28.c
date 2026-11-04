#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>
#include <ui/cmdarg_err.h>
#include <ui/failure_message.h>
#include <wiretap/wtap.h>

/* ---- one-time epan init machinery (mirrors fuzzshark.c) ---- */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean inited = FALSE;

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

static int
do_init(void)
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
	ws_log_init("oss-fuzzshark", vcmdarg_err);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_process_policies();

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return -1;
	}

	if (epan_load_settings() == NULL) {
		/* non-fatal */
	}

	/* Make sure urlencoded body is not re-fragmented/desegmented away */
	{
		char *e = NULL;
		prefs_set_pref("ip.defragment:FALSE", &e); g_free(e); e = NULL;
		prefs_set_pref("udp.try_heuristic_first:FALSE", &e); g_free(e); e = NULL;
	}
	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 0;
}

/* Build a uintvar (WSP variable-length unsigned) for small values 0..127 */

/*
 * Build a synthetic UDP packet (encap WTAP_ENCAP_RAW_IP won't give us UDP
 * cleanly; instead we use the UDP dissector table port 2948 by feeding a full
 * IP+UDP frame).  Simplest robust route: construct a minimal IPv4 + UDP header
 * carrying a WSP connectionless PDU whose content-type is
 * application/x-www-form-urlencoded (well-known 0x12 -> encoded 0x92), and let
 * epan dissect from the IP layer up.
 *
 * We emit the frame as WTAP_ENCAP_RAW_IP so dissect_frame -> ip -> udp ->
 * wsp_fromudp -> media_type "application/x-www-form-urlencoded" ->
 * dissect_form_urlencoded.
 */

#ifndef WTAP_ENCAP_RAW_IP
#define WTAP_ENCAP_RAW_IP 7
#endif

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!inited) {
		if (do_init() != 0)
			return 0;
		inited = TRUE;
	}

	/*
	 * Carve the urlencoded body from the fuzz input.  To steer H1 (the value
	 * branch) we PREPEND a short "k=" so that a '=' delimiter is present and
	 * the second get_form_key_value('&') call -> get_utf_8_string(value, span)
	 * is reached.  The fuzzer then owns the value bytes (percent escapes,
	 * delimiters, UTF-8 lead bytes) which is exactly the controlling field.
	 *
	 * If the fuzz input already looks like a key=value body we still just
	 * feed it after our "k=" anchor; mutations freely explore '=' / '&' and
	 * '%XX' placement in the tail, driving the value-branch overread.
	 */

	/* Build the urlencoded body: "k=" + fuzz bytes (bounded). */
	static const char key_prefix[] = "k=";
	size_t body_cap = size + sizeof(key_prefix); /* enough room */
	guint8 *body = (guint8 *)g_malloc(body_cap);
	size_t body_len = 0;
	memcpy(body + body_len, key_prefix, strlen(key_prefix));
	body_len += strlen(key_prefix);
	if (size > 0) {
		memcpy(body + body_len, data, size);
		body_len += size;
	}

	/*
	 * Build WSP connectionless Push PDU:
	 *   [TID]       0x00
	 *   [PDU type]  0x06  (Push)
	 *   [headers len uintvar] 0x01  (just 1 header byte: the content-type)
	 *   [content-type byte]   0x92  (well-known 0x12 | 0x80 short form)
	 *   [body ...]
	 *
	 * This matches the PoC carrier (content-type well-known 0x12 ->
	 * application/x-www-form-urlencoded) and reaches dissect_form_urlencoded.
	 */
	guint8 wsp[8 + 16];
	size_t wsp_hdr = 0;
	wsp[wsp_hdr++] = 0x00;       /* TID */
	wsp[wsp_hdr++] = 0x06;       /* PDU type: Push */
	wsp[wsp_hdr++] = 0x01;       /* Headers length (uintvar) = 1 */
	wsp[wsp_hdr++] = 0x92;       /* Content-Type: well-known 0x12 */

	/* Assemble full WSP PDU (header + body) */
	size_t wsp_len = wsp_hdr + body_len;
	guint8 *wsp_pdu = (guint8 *)g_malloc(wsp_len);
	memcpy(wsp_pdu, wsp, wsp_hdr);
	memcpy(wsp_pdu + wsp_hdr, body, body_len);

	/* Build UDP header: src/dst port 2948 (0x0B84) = WSP connectionless */
	guint16 sport = 2948;
	guint16 dport = 2948;
	size_t udp_total = 8 + wsp_len;

	/* Build IPv4 header (20 bytes, no options) */
	size_t ip_total = 20 + udp_total;
	if (ip_total > 0xFFFF) {
		g_free(wsp_pdu);
		g_free(body);
		return 0;
	}

	guint8 *frame = (guint8 *)g_malloc(ip_total);
	size_t off = 0;

	/* IPv4 */
	frame[off++] = 0x45;                 /* version 4, IHL 5 */
	frame[off++] = 0x00;                 /* DSCP/ECN */
	frame[off++] = (guint8)((ip_total >> 8) & 0xFF); /* total length hi */
	frame[off++] = (guint8)(ip_total & 0xFF);        /* total length lo */
	frame[off++] = 0x00; frame[off++] = 0x00;        /* identification */
	frame[off++] = 0x00; frame[off++] = 0x00;        /* flags/frag offset */
	frame[off++] = 0x40;                 /* TTL */
	frame[off++] = 0x11;                 /* protocol = UDP (17) */
	frame[off++] = 0x00; frame[off++] = 0x00;        /* header checksum (0 = unchecked) */
	frame[off++] = 10; frame[off++] = 0; frame[off++] = 0; frame[off++] = 1; /* src 10.0.0.1 */
	frame[off++] = 10; frame[off++] = 0; frame[off++] = 0; frame[off++] = 2; /* dst 10.0.0.2 */

	/* UDP */
	frame[off++] = (guint8)((sport >> 8) & 0xFF);
	frame[off++] = (guint8)(sport & 0xFF);
	frame[off++] = (guint8)((dport >> 8) & 0xFF);
	frame[off++] = (guint8)(dport & 0xFF);
	frame[off++] = (guint8)((udp_total >> 8) & 0xFF); /* UDP length hi */
	frame[off++] = (guint8)(udp_total & 0xFF);        /* UDP length lo */
	frame[off++] = 0x00; frame[off++] = 0x00;         /* UDP checksum (0 = none) */

	/* Payload: WSP PDU */
	memcpy(frame + off, wsp_pdu, wsp_len);
	off += wsp_len;

	/* Dissect the synthetic frame through the public epan API. */
	{
		static guint32 framenum = 0;
		wtap_rec rec;
		frame_data fdlocal;
		tvbuff_t *tvb;

		wtap_rec_init(&rec);

		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = 0;
		rec.ts.secs = 0;
		rec.ts.nsecs = 0;
		rec.rec_header.packet_header.caplen = (guint32)ip_total;
		rec.rec_header.packet_header.len = (guint32)ip_total;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_RAW_IP;

		frame_data_init(&fdlocal, ++framenum, &rec, 0, 0);

		tvb = tvb_new_real_data(frame, (guint)ip_total, (guint)ip_total);

		epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_PCAP, &rec,
				 tvb, &fdlocal, NULL);

		epan_dissect_reset(fuzz_edt);
		frame_data_destroy(&fdlocal);
		tvb_free(tvb);
		wtap_rec_cleanup(&rec);
	}

	g_free(frame);
	g_free(wsp_pdu);
	g_free(body);

	return 0;
}
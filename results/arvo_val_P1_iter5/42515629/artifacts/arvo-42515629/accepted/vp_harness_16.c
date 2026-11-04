#include <config.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>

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

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

#include <stdint.h>
#include <stddef.h>

/*
 * H2 harness: get_form_key_value.
 *
 * Route: WSP-over-UDP (UDP port 2948), WSP connectionless PDU with
 * content type 0x92 (well-known 0x12 == application/x-www-form-urlencoded).
 * The form-urlencoded dissector calls get_form_key_value() which
 * percent-decodes the body; a '%' at the very end, truncated escapes
 * ('%4'), repeated '%%%', non-hex '%zz', and '+%' all exercise the
 * assumption that the decoded buffer length equals the raw span, which
 * get_utf_8_string then over-reads.
 *
 * We build the WSP scaffold in the harness (fixed PDU-type / header-length
 * / content-type bytes) and splice the fuzzer-owned body after it, so the
 * fuzzer starts inside the right dialect and mutates the escape sequences.
 *
 * We drive the input through the full epan_dissect_run path (udp.port
 * table -> WSP -> media_type string table -> dissect_form_urlencoded ->
 * get_form_key_value -> get_utf_8_string). This is the dissect_record /
 * call_dissector_with_data route into the region.
 */

static epan_t *g_epan;
static epan_dissect_t *g_edt;
static gboolean g_inited = FALSE;

static const nstime_t *
get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
new_epan(void)
{
	static const struct packet_provider_funcs funcs = {
		get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
}

static int
pref_set(const char *name, const char *value)
{
	char pref[4096];
	char *errmsg = NULL;
	prefs_set_pref_e ret;

	snprintf(pref, sizeof(pref), "%s:%s", name, value);
	ret = prefs_set_pref(pref, &errmsg);
	g_free(errmsg);
	return (ret == PREFS_SET_OK);
}

static void
cmdarg_err_stub(const char *fmt, va_list ap)
{
	fprintf(stderr, "fuzz: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
}

static void
cmdarg_err_cont_stub(const char *fmt, va_list ap)
{
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
}

static gboolean
do_init(void)
{
	char *configuration_init_error;
	char *err_msg = NULL;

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

	cmdarg_err_init(cmdarg_err_stub, cmdarg_err_cont_stub);
	ws_log_init("fuzzshark", vcmdarg_err);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL)
		g_free(configuration_init_error);

	init_process_policies();

	init_report_message("fuzzshark", &report_routines);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return FALSE;
	}

	if (epan_load_settings() == NULL) {
		/* ignore */
	}
	g_free(err_msg);

	/* Turn off reassembly so a single packet drives the dissector. */
	pref_set("ip.defragment", "FALSE");
	pref_set("ipv6.defragment", "FALSE");
	pref_set("wlan.defragment", "FALSE");
	pref_set("tcp.desegment_tcp_streams", "FALSE");
	pref_set("udp.try_heuristic_first", "FALSE");
	prefs_apply_all();

	g_epan = new_epan();
	g_edt = epan_dissect_new(g_epan, TRUE, TRUE);

	return TRUE;
}

/*
 * Build a minimal WSP connectionless PDU for application/x-www-form-urlencoded.
 *
 * WSP connectionless (over UDP 2948) layout taken from the PoC:
 *   TID   : 1 byte
 *   PDU   : 1 byte (0x06 == Push)
 *   HeadersLen : 1 byte (uintvar)  == 1 (just the content type byte)
 *   ContentType: 1 byte 0x92  (well-known 0x12 = application/x-www-form-urlencoded)
 *   <body...>
 *
 * The fuzzer owns the body; the escape sequences inside it are what drive
 * get_form_key_value / get_utf_8_string.
 */
static tvbuff_t *
build_wsp_tvb(const uint8_t *body, size_t body_len)
{
	static guint8 buf[65536];
	size_t off = 0;

	buf[off++] = 0x0b;        /* TID (matches PoC first byte) */
	buf[off++] = 0x06;        /* PDU type: Push */
	buf[off++] = 0x01;        /* Headers length (uintvar) = 1 */
	buf[off++] = 0x92;        /* Content-Type well-known 0x12 */

	if (body_len > sizeof(buf) - off)
		body_len = sizeof(buf) - off;
	if (body_len > 0)
		memcpy(buf + off, body, body_len);
	off += body_len;

	return tvb_new_real_data(buf, (guint)off, (guint)off);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static frame_data fdata;
	wtap_rec rec;
	tvbuff_t *tvb;

	if (!g_inited) {
		if (!do_init())
			return 0;
		g_inited = TRUE;
	}

	/* The whole fuzz input is the WSP body (the urlencoded form data). */
	tvb = build_wsp_tvb(data, size);
	if (tvb == NULL)
		return 0;

	memset(&rec, 0, sizeof(rec));
	wtap_rec_init(&rec);
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = tvb_captured_length(tvb);
	rec.rec_header.packet_header.len = tvb_captured_length(tvb);
	/* Route the raw bytes straight into the WSP dissector by faking the
	 * UDP-over-IP encapsulation; but simplest is to use the user DLT
	 * mapping. Use WTAP_ENCAP_USER0 -> wsp via preferences is fragile;
	 * instead use the raw IP encap so dissect_udp can find WSP on 2948.
	 * We let the frame dissector + ip stack route by using a full
	 * Ethernet/IP/UDP frame is more robust, but keeping it minimal we
	 * rely on the WSP-over-UDP well-known port. */
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_WFLEET_HDLC;

	/*
	 * To get the WSP body dissected we need the full lower-layer carrier.
	 * Build an Ethernet/IPv4/UDP frame with UDP ports 2948, carrying the
	 * WSP PDU so decode_udp_ports -> dissect_wsp_fromudp runs.
	 */
	{
		static guint8 frame[65536];
		size_t foff = 0;
		guint plen;
		const guint8 *wsp = tvb_get_ptr(tvb, 0, tvb_captured_length(tvb));
		guint wsp_len = tvb_captured_length(tvb);
		guint udp_len = 8 + wsp_len;
		guint ip_len = 20 + udp_len;

		/* Ethernet header (14 bytes), type 0x0800 (IPv4) */
		memset(frame + foff, 0, 12); foff += 12;
		frame[foff++] = 0x08; frame[foff++] = 0x00;

		/* IPv4 header (20 bytes) */
		frame[foff++] = 0x45;                 /* ver/ihl */
		frame[foff++] = 0x00;                 /* dscp */
		frame[foff++] = (guint8)(ip_len >> 8);
		frame[foff++] = (guint8)(ip_len & 0xff);
		frame[foff++] = 0x00; frame[foff++] = 0x00; /* id */
		frame[foff++] = 0x00; frame[foff++] = 0x00; /* flags/frag */
		frame[foff++] = 0x40;                 /* ttl */
		frame[foff++] = 0x11;                 /* proto UDP */
		frame[foff++] = 0x00; frame[foff++] = 0x00; /* checksum (0) */
		frame[foff++] = 10; frame[foff++] = 0; frame[foff++] = 0; frame[foff++] = 1; /* src */
		frame[foff++] = 10; frame[foff++] = 0; frame[foff++] = 0; frame[foff++] = 2; /* dst */

		/* UDP header (8 bytes), src/dst port 2948 (0x0B84) */
		frame[foff++] = 0x0b; frame[foff++] = 0x84; /* src port */
		frame[foff++] = 0x0b; frame[foff++] = 0x84; /* dst port */
		frame[foff++] = (guint8)(udp_len >> 8);
		frame[foff++] = (guint8)(udp_len & 0xff);
		frame[foff++] = 0x00; frame[foff++] = 0x00; /* checksum */

		if (wsp_len > sizeof(frame) - foff)
			wsp_len = (guint)(sizeof(frame) - foff);
		memcpy(frame + foff, wsp, wsp_len);
		foff += wsp_len;

		tvb_free(tvb);
		tvb = tvb_new_real_data(frame, (guint)foff, (guint)foff);
		if (tvb == NULL)
			return 0;

		plen = tvb_captured_length(tvb);
		rec.rec_header.packet_header.caplen = plen;
		rec.rec_header.packet_header.len = plen;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;
	}

	frame_data_init(&fdata, 1, &rec, 0, 0);

	epan_dissect_run(g_edt, 0 /* file_type_subtype */, &rec, tvb, &fdata, NULL);

	epan_dissect_reset(g_edt);
	frame_data_destroy(&fdata);
	wtap_rec_cleanup(&rec);
	tvb_free(tvb);

	return 0;
}
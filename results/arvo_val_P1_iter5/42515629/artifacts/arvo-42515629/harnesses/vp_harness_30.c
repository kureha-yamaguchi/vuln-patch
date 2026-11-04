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
 * H1 harness: drive the WSP-over-UDP route into dissect_form_urlencoded,
 * exercising the VALUE branch (get_form_key_value(...,'&') ->
 * get_utf_8_string(value, next_offset - offset)).
 *
 * We build a frame starting from a UDP header (so the fuzzshark-style
 * ip_proto-udp target can route to port 2948 = WSP connectionless), then
 * a WSP connectionless PDU with content-type 0x12 (well-known encoded 0x92)
 * = application/x-www-form-urlencoded, then the body that the fuzzer owns.
 *
 * We set up a tvb that begins at the UDP layer and feed it to the UDP
 * dissector via its handle, so the whole WSP -> media_type ->
 * dissect_form_urlencoded chain runs.
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_handle_t udp_handle;
static int g_initialized = 0;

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
fuzzshark_pref_set(const char *name, const char *value)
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
	char *configuration_init_error;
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
	char *err_msg = NULL;

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("oss-fuzzshark", vcmdarg_err);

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

	epan_load_settings();

	/* Reduce fragmentation noise. */
	fuzzshark_pref_set("ip.defragment", "FALSE");
	fuzzshark_pref_set("ipv6.defragment", "FALSE");
	fuzzshark_pref_set("wlan.defragment", "FALSE");
	fuzzshark_pref_set("tcp.desegment_tcp_streams", "FALSE");
	fuzzshark_pref_set("udp.try_heuristic_first", "FALSE");
	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	/* Drive at the UDP layer so WSP connectionless (port 2948) is reached. */
	udp_handle = find_dissector("udp");

	return 1;
}

/* Encode a uintvar (WSP) into buf, return number of bytes used. */
static size_t
encode_uintvar(guint8 *buf, guint32 value)
{
	guint8 tmp[5];
	int n = 0;
	do {
		tmp[n++] = value & 0x7f;
		value >>= 7;
	} while (value != 0 && n < 5);
	/* Emit most-significant first, set continuation bit on all but last. */
	size_t out = 0;
	for (int i = n - 1; i >= 0; i--) {
		buf[out] = tmp[i] | (i == 0 ? 0x00 : 0x80);
		out++;
	}
	return out;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_initialized) {
		if (!do_init())
			return 0;
		g_initialized = 1;
	}

	if (udp_handle == NULL)
		return 0;

	/* Need at least a little body to splice. */
	if (size < 1)
		return 0;

	/*
	 * Build the full frame in a heap buffer:
	 *   [UDP header 8 bytes]
	 *   [WSP connectionless PDU]
	 *     TID (1 byte)
	 *     PDU type (1 byte) -- 0x06 (Push) carries content-type + body
	 *     Headers-Length uintvar (1 byte)
	 *     Content-Type (1 byte, well-known 0x92 = app/x-www-form-urlencoded)
	 *   [body: fuzzer-controlled]
	 *
	 * The fuzzer owns the body bytes; we build a key=value style body so the
	 * VALUE branch is reached, but let mutation drive '=' / '&' / '%' escapes.
	 * To bias toward a value branch while keeping the PoC usable, we prepend a
	 * minimal "a=" when the fuzzer input does not already contain an '='.
	 */

	/* Carve: use the whole input as the WSP body region (post-content-type). */
	const uint8_t *body = data;
	size_t body_len = size;

	int has_eq = 0;
	for (size_t i = 0; i < body_len; i++) {
		if (body[i] == '=') { has_eq = 1; break; }
	}

	/* Build buffer. */
	size_t max = 8 + 8 + body_len + 4 /* synthetic "a=" + slack */;
	guint8 *frame = (guint8 *) g_malloc(max);
	size_t off = 0;

	/* ---- UDP header (8 bytes) ---- */
	/* src port 0x0b84 (2948) */
	frame[off++] = 0x0b;
	frame[off++] = 0x84;
	/* dst port 0x0b84 (2948) -> WSP connectionless */
	frame[off++] = 0x0b;
	frame[off++] = 0x84;
	/* length placeholder (filled below) */
	size_t udp_len_off = off;
	frame[off++] = 0x00;
	frame[off++] = 0x00;
	/* checksum 0 (disabled) */
	frame[off++] = 0x00;
	frame[off++] = 0x00;

	/* ---- WSP connectionless PDU ---- */
	/* TID */
	frame[off++] = 0x01;
	/* PDU type 0x06 = Push */
	frame[off++] = 0x06;
	/* Headers-Length uintvar: just the content-type byte (1). */
	off += encode_uintvar(frame + off, 1);
	/* Content-Type: well-known encoded 0x12 | 0x80 = 0x92 */
	frame[off++] = 0x92;

	/* ---- Body ---- */
	if (!has_eq && body_len + off + 2 < max) {
		/* Prepend a synthetic key so the value branch is reached. */
		frame[off++] = 'a';
		frame[off++] = '=';
	}
	if (body_len > 0) {
		memcpy(frame + off, body, body_len);
		off += body_len;
	}

	/* Fix up UDP length. */
	{
		guint16 udp_total = (guint16)(off); /* from UDP header start = offset 0 */
		frame[udp_len_off]     = (udp_total >> 8) & 0xff;
		frame[udp_len_off + 1] = udp_total & 0xff;
	}

	/* Set up wtap record + tvb and dissect. The frame begins at the UDP layer,
	 * so we use the UDP dissector handle directly via the dissect machinery by
	 * giving the record a pkt_encap that the UDP dissector table understands.
	 * Simpler: run through epan_dissect_run with a RAW-UDP style encap is
	 * non-trivial; instead feed the UDP tvb straight into udp_handle via
	 * call_dissector_only through dissect_record is not directly reachable.
	 *
	 * We take the direct route: build a tvb and call the udp dissector handle.
	 */
	{
		wtap_rec rec;
		frame_data fdlocal;
		tvbuff_t *tvb;

		wtap_rec_init(&rec);
		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = 0;
		rec.ts.secs = 0;
		rec.ts.nsecs = 0;
		rec.rec_header.packet_header.caplen = (guint32)off;
		rec.rec_header.packet_header.len = (guint32)off;
		/* Use IP-less raw UDP-ish encap: WTAP_ENCAP_RAW_IP is common; but we
		 * built a bare UDP header, so use a user encap understood as raw.
		 * To guarantee the UDP dissector sees it, call its handle on the tvb
		 * below instead of relying on the frame encap. */
		rec.rec_header.packet_header.pkt_encap = 0;

		tvb = tvb_new_real_data(frame, (guint)off, (guint)off);
		if (tvb == NULL) {
			wtap_rec_cleanup(&rec);
			g_free(frame);
			return 0;
		}

		frame_data_init(&fdlocal, 1, &rec, 0, 0);

		/*
		 * Drive the UDP dissector handle directly over the tvb. The UDP
		 * dissector will parse src/dst port 2948 and route to WSP
		 * connectionless -> media_type -> dissect_form_urlencoded.
		 *
		 * We reach call_dissector_only via call_dissector_with_data by
		 * using epan_dissect_run with a proper record is the clean path;
		 * but to exercise the UDP handle directly we call through the
		 * public call_dissector_only equivalent exposed as call_dissector.
		 */
		fuzz_edt->pi.rec = &rec;
		fuzz_edt->pi.fd = &fdlocal;

		TRY {
			call_dissector_with_data(udp_handle, tvb, &fuzz_edt->pi,
						 fuzz_edt->tree, NULL);
		}
		CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
		}
		ENDTRY;

		epan_dissect_reset(fuzz_edt);
		frame_data_destroy(&fdlocal);
		tvb_free(tvb);
		wtap_rec_cleanup(&rec);
	}

	g_free(frame);
	return 0;
}
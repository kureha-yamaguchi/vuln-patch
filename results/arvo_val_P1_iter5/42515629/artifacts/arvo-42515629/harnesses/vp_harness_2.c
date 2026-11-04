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
#include <epan/exceptions.h>
#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

/*
 * H2 harness: get_form_key_value / dissect_form_urlencoded reached through
 * the WSP-over-UDP carrier, exactly like the recorded PoC.
 *
 * Root cause: dissect_form_urlencoded percent-decodes key/value via
 * get_form_key_value (shrinking the buffer by 2 bytes per '%XX'), but passes
 * the RAW tvb span length (next_offset - offset) to get_utf_8_string, which
 * then reads past the decoded heap buffer. Truncated / invalid escapes
 * ('%' at end, '%A', '%%%', '%zz', '+%') are the H2 targets: they make the
 * allocated/terminated length diverge from the span differently.
 *
 * We build the WSP/UDP container around a fuzzer-owned body. The body goes
 * straight into the WSP content as url-encoded form data (content-type 0x92 =
 * WSP well-known 0x12 = application/x-www-form-urlencoded). We do NOT clamp
 * the body bytes: the fuzzer owns escape positions and delimiters.
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int fuzz_initialized = 0;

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
fuzz_init_once(void)
{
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
	char *configuration_init_error;
	char *err_msg = NULL;
	e_prefs *prefs_p;

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	ws_log_init("oss-fuzzshark", vcmdarg_err);

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	prefs_p = epan_load_settings();
	(void)prefs_p;

	/* Turn off reassembly so a single packet drives the dissector. */
	{
		char *errmsg = NULL;
		prefs_set_pref((char *)"ip.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref((char *)"ipv6.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref((char *)"wlan.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref((char *)"tcp.desegment_tcp_streams:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_apply_all();
	}

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/*
 * Build a WSP connectionless Push PDU carrying the given body as the content,
 * with well-known content type 0x12 (application/x-www-form-urlencoded).
 *
 * Mirrors the shape of the PoC's WSP body:
 *   byte0 : TID            (fuzzer-controlled, from data)
 *   byte1 : PDU type       0x06 = Push
 *   byte2 : headers length (uintvar) = 1  -> just the content-type byte
 *   byte3 : content-type   0x92 = 0x12 | 0x80 short-form well-known
 *   rest  : content (url-encoded form body, fuzzer-owned)
 */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!fuzz_initialized) {
		fuzz_initialized = 1;
		if (!fuzz_init_once())
			return 0;
	}
	if (fuzz_epan == NULL || fuzz_edt == NULL)
		return 0;

	/* Need at least one byte for the TID. */
	if (size < 1)
		return 0;

	/* Carve: first byte -> TID; remainder -> url-encoded body. */
	guint8 tid = data[0];
	const uint8_t *body = data + 1;
	size_t body_len = size - 1;

	/* Build the WSP PDU buffer. 4-byte WSP header + body. */
	size_t wsp_len = 4 + body_len;
	guint8 *wsp = (guint8 *)g_malloc(wsp_len);
	wsp[0] = tid;      /* TID */
	wsp[1] = 0x06;     /* PDU type: Push */
	wsp[2] = 0x01;     /* headers length (uintvar) = 1 */
	wsp[3] = 0x92;     /* content-type 0x12 well-known | 0x80 */
	if (body_len > 0)
		memcpy(wsp + 4, body, body_len);

	/* Drive it through the WSP-connectionless UDP dissector via the
	 * "wtap_encap" / dissector table routing path used by fuzzshark:
	 * we set up a wtap_rec and let epan_dissect_run do the work, routing
	 * through the UDP port dissector table to WSP (port 2948). We emulate
	 * that by handing the WSP PDU directly to the WSP UDP dissector handle,
	 * which is the connectionless entry point (dissect_wsp_fromudp). */

	wtap_rec rec;
	frame_data fdlocal;
	tvbuff_t *tvb;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)wsp_len;
	rec.rec_header.packet_header.len = (guint32)wsp_len;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_WSP; /* may not exist; fall through below */

	/* The most reliable route into dissect_wsp_fromudp / dissect_wsp_common
	 * is to find the WSP UDP dissector handle and call it directly, feeding
	 * the WSP PDU as the tvb. This exercises the same call chain:
	 *   dissect_wsp_fromudp -> dissect_wsp_common -> dissector_try_string
	 *     -> dissect_form_urlencoded -> get_form_key_value / get_utf_8_string
	 */

	dissector_handle_t wsp_handle = find_dissector("wsp-cl");
	if (wsp_handle == NULL)
		wsp_handle = find_dissector("wsp");
	if (wsp_handle == NULL) {
		g_free(wsp);
		return 0;
	}

	frame_data_init(&fdlocal, 1, &rec, 0, 0);

	epan_dissect_reset(fuzz_edt);

	tvb = tvb_new_real_data(wsp, (guint)wsp_len, (gint)wsp_len);

	TRY {
		/* Prime packet_info state via epan dissect, then invoke WSP. */
		epan_dissect_fill_in_columns(fuzz_edt);
	}
	CATCH_ALL {
	}
	ENDTRY;

	TRY {
		add_new_data_source(&fuzz_edt->pi, tvb, "WSP");
		fuzz_edt->pi.fd = &fdlocal;
		fuzz_edt->pi.num = 1;
		fuzz_edt->pi.rec = &rec;
		fuzz_edt->pi.ptype = PT_UDP;
		fuzz_edt->pi.srcport = 2948;
		fuzz_edt->pi.destport = 2948;
		fuzz_edt->pi.layers = wmem_list_new(fuzz_edt->pi.pool);
		fuzz_edt->pi.current_proto = "WSP";

		call_dissector_only(wsp_handle, tvb, &fuzz_edt->pi, fuzz_edt->tree, NULL);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
		/* Expected: malformed packets throw; that is not a bug. */
	}
	ENDTRY;

	g_free(wsp);
	return 0;
}
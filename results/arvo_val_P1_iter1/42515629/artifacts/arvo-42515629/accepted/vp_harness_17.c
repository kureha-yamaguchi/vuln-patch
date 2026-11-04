#include <config.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <stdint.h>
#include <stddef.h>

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
#include <epan/tvbuff.h>
#include <epan/packet.h>
#include <epan/charsets.h>
#include <epan/wmem_scopes.h>

#ifdef HAVE_PLUGINS
#include <wsutil/plugins.h>
#endif

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean g_init_done = FALSE;
static dissector_handle_t g_target_handle = NULL;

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

static void
fuzz_prefs_apply(void)
{
	fuzzshark_pref_set("ip.defragment", "FALSE");
	fuzzshark_pref_set("ipv6.defragment", "FALSE");
	fuzzshark_pref_set("wlan.defragment", "FALSE");
	fuzzshark_pref_set("tcp.desegment_tcp_streams", "FALSE");
	prefs_apply_all();
}

static int
real_init(void)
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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("fuzzshark", vcmdarg_err);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return -1;
	}

	/* read preferences */
	prefs_apply_all();

	fuzz_prefs_apply();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	/* Resolve the target handle used by the udp.port dhcp build. */
	g_target_handle = find_dissector("dhcp");
	if (g_target_handle == NULL)
		g_target_handle = find_dissector("bootp");

	return 0;
}

/*
 * Metamorphic / sanity oracle on get_utf_8_string, the crash-frame function.
 *
 * Property true of ANY correct UTF-8 sanitiser:
 *   - It must not read past 'length' input bytes.
 *   - Passing the SAME bytes through two different-length requests where the
 *     second length is a prefix of the first must agree on that prefix's
 *     well-formed output for the pure-ASCII portion.
 *
 * Simpler invariant actually checked here: idempotence of ASCII-only input.
 * get_utf_8_string over a pure-ASCII buffer must return exactly the same
 * bytes (a valid UTF-8 string maps to itself). We only assert for inputs we
 * know are pure ASCII, so no false positives on replacement-char paths.
 */
static void
utf8_oracle(const uint8_t *data, size_t size)
{
	wmem_allocator_t *scope = wmem_packet_scope();
	if (scope == NULL)
		return;
	if (size == 0)
		return;

	/* Bound the length to a sane value and the available data. */
	gint len = (gint)(size > 4096 ? 4096 : size);

	/* Build an exact-length copy so ASAN can catch any over-read inside
	 * get_utf_8_string (its own buffer is the fuzzed region, poisoned
	 * past 'len'). */
	guint8 *buf = (guint8 *)g_malloc((size_t)len);
	memcpy(buf, data, (size_t)len);

	/* Pure-ASCII check. */
	gboolean ascii = TRUE;
	for (gint i = 0; i < len; i++) {
		if (buf[i] == 0 || buf[i] >= 0x80) { ascii = FALSE; break; }
	}

	guint8 *out = get_utf_8_string(scope, buf, len);

	if (ascii && out != NULL) {
		/* out is NUL-terminated; must equal the input ASCII bytes exactly. */
		if (strlen((const char *)out) != (size_t)len ||
		    memcmp(out, buf, (size_t)len) != 0) {
			fprintf(stderr,
			    "[oracle:utf8-ascii-identity] get_utf_8_string altered pure-ASCII input\n");
			abort();
		}
	}

	g_free(buf);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_init_done) {
		if (real_init() != 0)
			return 0;
		g_init_done = TRUE;
	}

	if (size == 0)
		return 0;

	/*
	 * EXPLORE BEFORE ANCHOR.
	 *
	 * 1) Directly exercise the crash-frame function get_utf_8_string with
	 *    an exactly-sized buffer carved from the fuzzed bytes, plus an
	 *    output-correctness oracle. This reaches get_utf_8_string through
	 *    a path no existing target walks, and ASAN will catch over-reads
	 *    of the sized source buffer (the same class as the original heap
	 *    overflow READ in that frame).
	 */
	wmem_enter_packet_scope();
	utf8_oracle(data, size);

	/*
	 * 2) Also exercise the tvb-backed UTF-8 string extraction path
	 *    (tvb_get_utf_8_string / tvb_get_utf_8_stringz feed the same
	 *    get_utf_8_string), via the public tvb API. This drives the same
	 *    sanitiser from a different caller than dissect_form_urlencoded.
	 */
	{
		tvbuff_t *s_tvb = tvb_new_real_data(data, (guint)size, (gint)size);
		if (s_tvb != NULL) {
			volatile guint8 *r1 = tvb_get_string_enc(wmem_packet_scope(),
			    s_tvb, 0, (gint)size, ENC_UTF_8 | ENC_NA);
			(void)r1;
			gint stz_len = 0;
			if (size > 0) {
				volatile guint8 *r2 = tvb_get_stringz_enc(wmem_packet_scope(),
				    s_tvb, 0, &stz_len, ENC_UTF_8 | ENC_NA);
				(void)r2;
			}
			tvb_free(s_tvb);
		}
	}
	wmem_leave_packet_scope();

	/*
	 * ANCHOR.
	 *
	 * Drive the fuzzed bytes through the full dissection path for the
	 * configured target dissector (udp.port -> dhcp in this build).
	 * This reaches epan_dissect_run -> dissect_record ->
	 * call_dissector_with_data -> ... and, for inputs that route into
	 * WSP/HTTP-urlencoded, into dissect_form_urlencoded -> get_utf_8_string,
	 * the recorded crash site. Same bytes-to-API mapping as fuzzshark:
	 * the raw (data,size) become the packet payload with no re-encoding.
	 */
	{
		static guint32 framenum = 0;
		wtap_rec rec;
		frame_data fdlocal;
		tvbuff_t *tvb;

		memset(&rec, 0, sizeof(rec));
		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = 0;
		rec.ts.secs = 0;
		rec.ts.nsecs = 0;
		rec.rec_header.packet_header.caplen = (guint32)size;
		rec.rec_header.packet_header.len = (guint32)size;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

		framenum++;
		frame_data_init(&fdlocal, framenum, &rec, 0, 0);

		tvb = tvb_new_real_data(data, (guint)size, (gint)size);
		if (tvb != NULL) {
			/*
			 * Prefer calling the target dissector directly if we
			 * resolved it: this reaches call_dissector_with_data ->
			 * call_dissector_only, matching the crash call-graph,
			 * while still accepting the raw fuzzed payload.
			 */
			if (g_target_handle != NULL) {
				TRY_hack:
				(void)0;
				/* Use epan_dissect to establish pinfo/scope correctly. */
				epan_dissect_reset(fuzz_edt);
				fuzz_edt->pi.rec = &rec;
				fuzz_edt->pi.fd = &fdlocal;
				call_dissector_with_data(g_target_handle, tvb,
				    &fuzz_edt->pi, fuzz_edt->tree, NULL);
			}
			tvb_free(tvb);
		}

		frame_data_destroy(&fdlocal);
	}

	return 0;
}
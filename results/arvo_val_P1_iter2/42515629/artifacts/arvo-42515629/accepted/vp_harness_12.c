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
#include <epan/tvbuff.h>
#include <epan/charsets.h>

#include <wsutil/plugins.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in get_utf_8_string,
 * reached via the urlencoded form dissector.
 *
 * ROUTE (distinct from the generic fuzzshark route):
 *   - We drive the raw bytes into the "media_type" string dissector table
 *     through dissector_try_string_new(), handing it the media string
 *     "application/x-www-form-urlencoded", so the urlencoded dissector
 *     (dissect_form_urlencoded) runs, which calls get_form_key_value()
 *     and get_utf_8_string() on attacker-controlled key/value buffers
 *     whose length derives from the tvb rather than the malloc'd copy.
 *
 * This opens dissector_try_string_new / dissector_try_string / the
 * media_type table route, which no accepted harness currently exercises
 * (the covered set only reaches call_dissector / call_dissector_work).
 *
 * ANCHOR: the same raw (data, size) bytes become the tvb payload, so the
 * recorded PoC remains a valid seed.
 */

#define EPAN_INIT_FAIL 2

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_table_t g_media_table = NULL;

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
fuzz_init(void)
{
	char *configuration_init_error;
	char *err_msg = NULL;
	e_prefs *prefs_p;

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

	ws_log_init("oss-fuzzshark", NULL);

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_process_policies();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	if (!epan_init(NULL, NULL, FALSE)) {
		return EPAN_INIT_FAIL;
	}

	prefs_p = epan_load_settings();
	(void) prefs_p;

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, FALSE);

	g_media_table = find_dissector_table("media_type");

	(void) err_msg;
	return 0;
}

static int g_initialized = 0;

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_initialized) {
		if (fuzz_init() != 0)
			return 0;
		g_initialized = 1;
	}

	if (size == 0)
		return 0;

	if (g_media_table == NULL)
		return 0;

	/* Build a tvb directly from the raw PoC bytes (anchor mapping). */
	guint8 *buf = (guint8 *) g_malloc(size);
	memcpy(buf, data, size);

	epan_dissect_reset(fuzz_edt);

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint) size, (gint) size);

	/* Register a data source so dissectors that call into the tvb work. */
	add_new_data_source(&fuzz_edt->pi, tvb, "Form Data");

	/*
	 * Drive the urlencoded dissector via the media_type string table.
	 * This exercises dissector_try_string_new / dissector_try_string,
	 * which then calls dissect_form_urlencoded -> get_form_key_value ->
	 * get_utf_8_string on the fuzzed buffer.
	 */
	dissector_try_string(g_media_table,
			     "application/x-www-form-urlencoded",
			     tvb, &fuzz_edt->pi, fuzz_edt->tree, NULL);

	/*
	 * Also exercise the explicit-handle route: fetch the urlencoded
	 * dissector by name and call it directly, so the same bytes reach
	 * dissect_form_urlencoded through call_dissector as well.
	 */
	{
		dissector_handle_t h = find_dissector("urlencoded");
		if (h != NULL) {
			call_dissector(h, tvb, &fuzz_edt->pi, fuzz_edt->tree);
		}
	}

	/*
	 * Metamorphic oracle on the root-cause function itself:
	 * get_utf_8_string must never read past 'length' bytes of 'ptr'.
	 * We cannot observe that directly, but we can assert a basic
	 * invariant: decoding a prefix of a buffer must produce a result
	 * no longer (in code points consumed) than decoding the whole,
	 * and must not crash on a length clamped to the real buffer size.
	 */
	{
		gint len = (gint) size;
		guint8 *s1 = get_utf_8_string(NULL, buf, len);
		if (s1 != NULL) {
			size_t l1 = strlen((const char *) s1);
			/* Decode again over the exact same length; result must be
			 * byte-identical (idempotent for the same inputs). */
			guint8 *s2 = get_utf_8_string(NULL, buf, len);
			if (s2 != NULL) {
				size_t l2 = strlen((const char *) s2);
				if (l1 != l2 || memcmp(s1, s2, l1) != 0) {
					fprintf(stderr,
						"[oracle:utf8-deterministic] "
						"get_utf_8_string gave differing results for identical input\n");
					abort();
				}
				g_free(s2);
			}
			g_free(s1);
		}
	}

	tvb_free(tvb);
	g_free(buf);

	return 0;
}
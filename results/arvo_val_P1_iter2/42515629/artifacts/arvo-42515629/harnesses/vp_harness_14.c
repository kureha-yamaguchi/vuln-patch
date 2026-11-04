#include <stdint.h>
#include <stddef.h>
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
#include <epan/packet.h>
#include <epan/tvbuff.h>

#include "FuzzerInterface.h"

/*
 * Sibling-bug harness for the heap-buffer-overflow in get_utf_8_string()
 * reached from dissect_form_urlencoded().
 *
 * Root cause: get_utf_8_string() reads look-ahead bytes (ptr[1..3]) for
 * multibyte UTF-8 lead bytes while the length budget is tracked against a
 * buffer whose extent came from get_form_key_value() (g_malloc'd), and the
 * two can disagree, so a truncated multibyte sequence near the end of the
 * decoded key/value buffer over-reads.
 *
 * ROUTE: rather than re-driving the generic epan_dissect_run() path that the
 * accepted harness already uses, this harness opens a DIRECT route into the
 * touched region by looking up the "media_type" string dissector table and
 * calling dissector_try_string_new() with "application/x-www-form-urlencoded".
 * That drives the same bytes straight through dissect_form_urlencoded() ->
 * get_form_key_value() -> get_utf_8_string(), bypassing the WSP/UDP wrapper
 * frames of the original PoC. dissector_try_string_new / find_dissector_table
 * / tvb_new_real_data are the real public API; the inner frames are reached,
 * not called.
 */

#define EPAN_INIT_FAIL 2

static epan_t        *fuzz_epan;
static epan_dissect_t *fuzz_edt;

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
	static int initialized = 0;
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

	if (initialized)
		return 0;
	initialized = 1;

	ws_log_init("oss-fuzzshark", NULL);

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return EPAN_INIT_FAIL;
	}

	epan_load_settings();

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static dissector_table_t media_table = NULL;
	tvbuff_t *tvb;
	guint8 *copy;

	if (fuzz_init_once() != 0)
		return 0;

	if (size == 0 || size > 65535)
		return 0;

	if (media_table == NULL) {
		media_table = find_dissector_table("media_type");
		if (media_table == NULL)
			return 0;
	}

	/* Fresh dissection state for each input. */
	epan_dissect_reset(fuzz_edt);

	/*
	 * Keep the PoC bytes-to-API mapping: the fuzzed bytes become the raw
	 * payload of a tvb, exactly the buffer dissect_form_urlencoded() will
	 * parse into key/value pieces that get_utf_8_string() then decodes.
	 */
	copy = (guint8 *) g_malloc(size);
	memcpy(copy, data, size);

	tvb = tvb_new_real_data(copy, (guint) size, (gint) size);
	tvb_set_free_cb(tvb, g_free);

	add_new_data_source(&fuzz_edt->pi, tvb, "urlencoded form");

	/*
	 * Direct route into the touched region: hand the string dissector
	 * table the canonical media type for the urlencoded form dissector.
	 * This reaches dissect_form_urlencoded -> get_form_key_value ->
	 * get_utf_8_string without the WSP/UDP wrapper frames from the
	 * original PoC, i.e. a different entry path into the same code.
	 */
	dissector_try_string_new(media_table,
	                         "application/x-www-form-urlencoded",
	                         tvb, &fuzz_edt->pi, fuzz_edt->tree, TRUE, NULL);

	return 0;
}
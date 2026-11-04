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

/* These are the public API entry points we route through.
 * They are declared in epan/packet.h and epan/charsets.h, pulled in
 * transitively by the headers above (epan/epan_dissect.h -> epan/packet.h).
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean fuzz_ready = FALSE;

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
fuzz_setup(void)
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

	ws_log_init("oss-fuzzshark", NULL);
	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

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

	epan_load_settings();

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!fuzz_ready) {
		if (!fuzz_setup())
			return 0;
		fuzz_ready = TRUE;
	}

	if (size == 0)
		return 0;

	/* Find the "media_type" string dissector table, which is what maps
	 * content-type strings (e.g. application/x-www-form-urlencoded) to
	 * the urlencoded dissector.  This is the NEW route: we invoke the
	 * subdissector directly via the string dissector table API
	 * (dissector_try_string / dissector_try_string_new) rather than the
	 * generic frame -> ... -> call_dissector path the reference harness uses.
	 */
	dissector_table_t media_table = find_dissector_table("media_type");
	if (media_table == NULL)
		return 0;

	/* Build a tvb directly from the fuzzed bytes (no length prefix, no
	 * re-encoding) so the recorded PoC bytes feed straight into
	 * get_form_key_value / get_utf_8_string inside dissect_form_urlencoded.
	 */
	guint8 *buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (gint)size);
	if (tvb == NULL) {
		g_free(buf);
		return 0;
	}

	epan_dissect_reset(fuzz_edt);

	/* Register the tvb as a data source so downstream dissectors that
	 * reference offsets have a valid backing. */
	add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz Data");
	tvb_set_free_cb(tvb, g_free);

	/* Primary route: resolve the urlencoded dissector through the media_type
	 * string table.  This drives dissector_try_string_new ->
	 * call_dissector_work -> call_dissector_through_handle ->
	 * dissect_form_urlencoded -> get_form_key_value -> get_utf_8_string,
	 * reaching the vulnerable frame along a path no accepted harness takes. */
	fuzz_edt->pi.can_desegment = 0;
	fuzz_edt->pi.current_proto = "Fuzz";

	dissector_try_string(media_table,
			     "application/x-www-form-urlencoded",
			     tvb, &fuzz_edt->pi, fuzz_edt->tree, NULL);

	/* Secondary route into the same region: directly invoke the dissector
	 * handle via call_dissector_only (public entry point) if we can find
	 * it, so that both the string-table path and the direct-handle path
	 * through call_dissector_work are exercised on the same fuzzed bytes. */
	dissector_handle_t h = find_dissector("urlencoded");
	if (h != NULL) {
		tvbuff_t *tvb2 = tvb_new_real_data(data, (guint)size, (gint)size);
		if (tvb2 != NULL) {
			add_new_data_source(&fuzz_edt->pi, tvb2, "Fuzz Data 2");
			call_dissector_only(h, tvb2, &fuzz_edt->pi, fuzz_edt->tree, NULL);
			tvb_free(tvb2);
		}
	}

	return 0;
}
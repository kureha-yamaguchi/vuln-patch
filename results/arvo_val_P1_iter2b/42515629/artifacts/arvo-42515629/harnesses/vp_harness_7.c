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
#include <epan/tvbuff.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>

#include <ui/cmdarg_err.h>
#include <ui/failure_message.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>

#include <wiretap/wtap.h>

static int g_initialized = 0;
static epan_dissect_t *g_edt = NULL;

static void
fz_cmdarg_err(const char *fmt, va_list ap)
{
	fprintf(stderr, "oss-fuzzshark: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
}

static void
fz_cmdarg_err_cont(const char *fmt, va_list ap)
{
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
}

static const nstime_t *
fz_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
fz_epan_new(void)
{
	static const struct packet_provider_funcs funcs = {
		fz_get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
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

	ws_log_init("oss-fuzzshark", NULL);

	cmdarg_err_init(fz_cmdarg_err, fz_cmdarg_err_cont);
	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}
	init_report_message("oss-fuzzshark", &report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	epan_load_settings();
	prefs_apply_all();

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	tvbuff_t *tvb;
	dissector_table_t media_table;
	epan_t *session;

	if (size == 0)
		return 0;

	if (!g_initialized) {
		if (!do_init())
			return 0;
		g_initialized = 1;
	}

	/*
	 * Look up the "media_type" string dissector table. The
	 * http-urlencoded dissector registers itself here under the key
	 * "application/x-www-form-urlencoded". We reach dissect_form_urlencoded
	 * via dissector_try_string_new() -- a route no accepted harness takes.
	 */
	media_table = find_dissector_table("media_type");
	if (media_table == NULL)
		return 0;

	session = fz_epan_new();
	if (session == NULL)
		return 0;

	g_edt = epan_dissect_new(session, TRUE, TRUE);
	if (g_edt == NULL) {
		epan_free(session);
		return 0;
	}

	/* Build a tvb from the raw fuzzed bytes, exactly as given. */
	tvb = tvb_new_real_data(data, (guint)size, (gint)size);
	if (tvb == NULL) {
		epan_dissect_free(g_edt);
		g_edt = NULL;
		epan_free(session);
		return 0;
	}

	add_new_data_source(&g_edt->pi, tvb, "Fuzz Data");

	/*
	 * Drive the payload directly into the urlencoded dissector through
	 * the string dissector table. This reaches:
	 *   dissector_try_string_new -> call_dissector_work ->
	 *   call_dissector_through_handle -> dissect_form_urlencoded ->
	 *   get_utf_8_string
	 * which is the same root-cause region as the recorded PoC but via a
	 * different (string-table) entry route than the WSP/UDP chain.
	 */
	dissector_try_string_new(media_table,
	                         "application/x-www-form-urlencoded",
	                         tvb, &g_edt->pi, g_edt->tree, TRUE, NULL);

	tvb_free(tvb);
	epan_dissect_free(g_edt);
	g_edt = NULL;
	epan_free(session);

	return 0;
}
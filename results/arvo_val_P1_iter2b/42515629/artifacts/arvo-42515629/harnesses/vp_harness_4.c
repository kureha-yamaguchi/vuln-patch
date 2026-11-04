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

#include <epan/packet.h>
#include <epan/tvbuff.h>

/* ------------------------------------------------------------------ */
/* One-time epan init, modelled on fuzzshark.c                         */
/* ------------------------------------------------------------------ */

static int           g_inited = 0;
static epan_t       *g_epan;
static epan_dissect_t *g_edt;

static const nstime_t *
fuzz_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
fuzz_epan_new(void)
{
	static const struct packet_provider_funcs funcs = {
		fuzz_get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
}

static void
fuzz_cmdarg_err(const char *msg_format, va_list ap)
{
	fprintf(stderr, "oss-fuzzshark: ");
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static void
fuzz_cmdarg_err_cont(const char *msg_format, va_list ap)
{
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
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
	e_prefs *prefs_p;

	ws_log_init("oss-fuzzshark", fuzz_cmdarg_err);
	cmdarg_err_init(fuzz_cmdarg_err, fuzz_cmdarg_err_cont);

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

	prefs_p = epan_load_settings();
	(void)prefs_p;

	prefs_apply_all();

	g_epan = fuzz_epan_new();
	if (g_epan == NULL)
		return 0;

	g_edt = epan_dissect_new(g_epan, TRUE, TRUE);
	if (g_edt == NULL)
		return 0;

	return 1;
}

/* ------------------------------------------------------------------ */
/* Harness                                                             */
/* ------------------------------------------------------------------ */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_inited) {
		g_inited = do_init() ? 1 : -1;
	}
	if (g_inited != 1)
		return 0;

	if (size == 0 || size > 65535)
		return 0;

	/*
	 * Anchor: feed the raw PoC bytes to the HTTP urlencoded dissector,
	 * which is the body of the crash stack:
	 *   dissect_form_urlencoded -> get_form_key_value -> get_utf_8_string
	 *
	 * This takes a route NOT exercised by the generic frame-based
	 * harness: we obtain the "urlencoded" dissector handle directly
	 * and drive the fuzzed bytes through call_dissector_with_data,
	 * setting pinfo->match_string so the data_name path is populated.
	 */
	dissector_handle_t urlenc = find_dissector("urlencoded");
	if (urlenc == NULL)
		return 0;

	/* Build a tvb directly over the fuzzed payload (no re-encoding). */
	guint8 *buf = (guint8 *) g_malloc(size);
	memcpy(buf, data, size);

	epan_dissect_reset(g_edt);

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (gint)size);
	if (tvb == NULL) {
		g_free(buf);
		return 0;
	}

	/* Set up a minimal packet_info by hand through the edt's pi. */
	packet_info *pinfo = &g_edt->pi;

	/* Give match_string a value so dissect_form_urlencoded's
	 * data_name path runs (col_append etc.), exercising the branch
	 * that depends on pinfo->match_string. */
	const char *saved_match = pinfo->match_string;
	pinfo->match_string = "application/x-www-form-urlencoded";

	tvb_set_free_cb(tvb, g_free);

	/*
	 * call_dissector_with_data -> call_dissector_only ->
	 * call_dissector_work -> call_dissector_through_handle ->
	 * dissect_form_urlencoded -> get_utf_8_string
	 *
	 * This is the anchored call that reproduces the known heap read;
	 * on a fixed build it simply dissects and returns, after which the
	 * route above remains open for the fuzzer to explore via mutation.
	 */
	TRY {
		add_new_data_source(pinfo, tvb, "Fuzz urlencoded");
		call_dissector_with_data(urlenc, tvb, pinfo, g_edt->tree, NULL);
	}
	CATCH_ALL {
		/* Exceptions from bounds checks are expected; swallow them so
		 * the fuzzer keeps exploring. A real heap-overflow is caught
		 * by the sanitizer, not by this handler. */
	}
	ENDTRY;

	pinfo->match_string = saved_match;

	return 0;
}
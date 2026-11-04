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
#include <epan/packet.h>
#include <epan/tvbuff.h>
#include <epan/exceptions.h>
#include <epan/proto.h>

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

static int g_initialized = 0;
static epan_t *fuzz_epan = NULL;
static epan_dissect_t *fuzz_edt = NULL;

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
init_all(void)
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
	ws_log_init("fuzzshark", vcmdarg_err);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_process_policies();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	prefs_p = epan_load_settings();
	(void) prefs_p;

	proto_disable_all();

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	(void) err_msg;
	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_initialized) {
		if (!init_all()) {
			/* Can't proceed */
			return 0;
		}
		g_initialized = 1;
	}

	if (size == 0)
		return 0;

	/* Find the media_type dissector table (where application/x-www-form-urlencoded lives). */
	dissector_table_t media_table = find_dissector_table("media_type");
	if (media_table == NULL)
		return 0;

	/* Build a tvb directly from the fuzz bytes - same bytes-to-API mapping
	 * as the reference target (raw payload, no length prefix, no re-encoding). */
	guint8 *buf = (guint8 *) g_malloc(size);
	memcpy(buf, data, size);

	epan_dissect_reset(fuzz_edt);

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint) size, (gint) size);
	tvb_set_free_cb(tvb, g_free);

	/* Set up a minimal packet_info by (ab)using the edt's pi. */
	packet_info *pinfo = &fuzz_edt->pi;

	/* The urlencoded dissector reads pinfo->match_string and pinfo->pool.
	 * dissector_try_string sets match_string for us; pinfo->pool must be valid. */
	add_new_data_source(pinfo, tvb, "Fuzz");

	TRY {
		/* Anchor path: drive the same string that the WSP/HTTP path would
		 * eventually hand to the media_type table, straight into
		 * dissect_form_urlencoded -> get_utf_8_string. */
		dissector_try_string(media_table,
				     "application/x-www-form-urlencoded",
				     tvb, pinfo, fuzz_edt->tree, NULL);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERROR {
		/* Swallow normal dissector exceptions - we only care about
		 * sanitizer-detected memory errors. */
	}
	ENDTRY;

	/* EXPLORE: re-drive through sibling media types / entry points so the
	 * fuzzer can discover other inputs hitting get_utf_8_string along
	 * other string-table paths. */
	{
		static const char *siblings[] = {
			"application/x-www-form-urlencoded",
			"text/plain",
			"application/json",
			"application/octet-stream",
		};
		for (size_t i = 0; i < sizeof(siblings)/sizeof(siblings[0]); i++) {
			TRY {
				dissector_try_string(media_table, siblings[i],
						     tvb, pinfo, fuzz_edt->tree, NULL);
			}
			CATCH_BOUNDS_AND_DISSECTOR_ERROR {
			}
			ENDTRY;
		}
	}

	return 0;
}
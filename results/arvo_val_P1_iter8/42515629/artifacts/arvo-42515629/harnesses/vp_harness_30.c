#include <config.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>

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

#ifdef HAVE_PLUGINS
#include <wsutil/plugins.h>
#endif

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean initialized = FALSE;

static dissector_handle_t urlencoded_handle;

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

	char *err_msg = NULL;

	/* Logging first so later init can report. */
	ws_log_init("oss-fuzzshark", NULL);

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	/*
	 * Privileges policy MUST be initialized before configuration_init(),
	 * otherwise started_with_special_privs() fatals.
	 */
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

	/* wiretap MUST be initialized before epan_init so the encap table exists. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	epan_load_settings();

	prefs_apply_all();

	urlencoded_handle = find_dissector("http-urlencoded");

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (!real_init()) {
			/* Can't recover; just refuse to do work. */
			return 0;
		}
		initialized = TRUE;
	}

	if (urlencoded_handle == NULL)
		return 0;

	/* keep per-input work tiny */
	if (size > 65535)
		size = 65535;

	{
		/* Copy the fuzz bytes verbatim into a library-owned real-data tvb.
		 * Mapping matches the reference target: (data, size) straight through,
		 * no prefix, no re-encoding. */
		guint8 *buf = (guint8 *) g_malloc(size ? size : 1);
		if (size)
			memcpy(buf, data, size);

		tvbuff_t *tvb = tvb_new_real_data(buf, (guint) size, (gint) size);
		tvb_set_free_cb(tvb, g_free);

		/* Minimal packet_info driven directly (we don't run the full frame
		 * pipeline; we invoke the leaf dissector through the real
		 * call_dissector_with_data path, which exercises
		 * call_dissector_only -> call_dissector_work ->
		 * call_dissector_through_handle -> dissect_form_urlencoded ->
		 * get_utf_8_string, and ENC_UTF_8 field extraction via
		 * proto_tree_add_item inside that dissector). */

		/* Reset the dissect object so its pool/tree are fresh. It was created
		 * and run before? No—on first use it is freshly created. We must only
		 * reset AFTER it has been run at least once. Use a run via
		 * epan machinery is heavy; instead use the edt's own pinfo/tree which
		 * epan_dissect_new already initialized. */

		packet_info *pinfo = &fuzz_edt->pi;

		/* Give pinfo a usable pool and layer list for this input. The pool
		 * from epan_dissect_new persists; set up per-packet fields. */
		pinfo->match_string = NULL;

		TRY {
			add_new_data_source(pinfo, tvb, "Fuzz Data");
			/* media_str via data=NULL => data_name NULL branch;
			 * this still drives the key/value get_utf_8_string scans. */
			call_dissector_with_data(urlencoded_handle, tvb, pinfo,
						 fuzz_edt->tree, NULL);
		}
		CATCH_ALL {
		}
		ENDTRY;
	}

	/* Reset for the next input: this is safe because the edt has now been
	 * used (tree/pinfo populated) and epan_dissect_reset expects a used edt. */
	epan_dissect_reset(fuzz_edt);

	return 0;
}
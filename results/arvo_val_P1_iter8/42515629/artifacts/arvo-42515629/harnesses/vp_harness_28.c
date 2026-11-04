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
#include <epan/exceptions.h>
#include <epan/tvbuff.h>

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean g_inited = FALSE;

static dissector_handle_t wsp_handle;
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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	/* Privileges must be set up before configuration_init(). */
	init_process_policies();

	ws_log_init("fuzzshark", NULL);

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
		return 0;
	}

	epan_load_settings();

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	wsp_handle = find_dissector("wsp");
	urlencoded_handle = find_dissector("urlencoded");

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_inited) {
		if (!real_init()) {
			/* Can't proceed; just don't crash. */
			return 0;
		}
		g_inited = TRUE;
	}

	if (size == 0)
		return 0;

	/* Copy the fuzz bytes into a buffer that persists for the whole
	 * dissection (the tvb holds a pointer to it). */
	guint8 *buf = (guint8 *) g_malloc(size);
	memcpy(buf, data, size);

	/* Anchor route: feed (data, size) exactly, like the reference
	 * harness does for the "wsp" target. The PoC bytes ARE a WSP PDU
	 * that routes WSP -> http-urlencoded -> get_utf_8_string. */
	volatile gboolean caught = FALSE;

	TRY {
		tvbuff_t *tvb = tvb_new_real_data(buf, (guint) size, (gint) size);
		add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz Data");

		fuzz_edt->pi.current_proto = "Fuzz";
		fuzz_edt->pi.fd->pkt_len = (guint) size;
		fuzz_edt->pi.fd->cap_len = (guint) size;

		if (wsp_handle != NULL) {
			call_dissector_only(wsp_handle, tvb, &fuzz_edt->pi,
					    fuzz_edt->tree, NULL);
		}
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERROR {
		caught = TRUE;
	}
	ENDTRY;
	(void) caught;

	/* Reset the dissection object for the next iteration. It was
	 * created by epan_dissect_new() and is reusable via reset. */
	epan_dissect_reset(fuzz_edt);

	/* Exploration route: also push the SAME bytes directly at the
	 * urlencoded dissector (H2 neighbourhood: the same get_utf_8_string
	 * scanner, reached via a different caller offset / entry point).
	 * This drives value/key branches without the WSP scaffold, so the
	 * fuzzer can vary the decoded buffer tail independently. */
	if (urlencoded_handle != NULL) {
		guint8 *buf2 = (guint8 *) g_malloc(size);
		memcpy(buf2, data, size);

		volatile gboolean caught2 = FALSE;
		TRY {
			tvbuff_t *tvb2 = tvb_new_real_data(buf2, (guint) size, (gint) size);
			add_new_data_source(&fuzz_edt->pi, tvb2, "Fuzz Data 2");

			fuzz_edt->pi.current_proto = "Fuzz";
			fuzz_edt->pi.fd->pkt_len = (guint) size;
			fuzz_edt->pi.fd->cap_len = (guint) size;
			fuzz_edt->pi.match_string = NULL;

			call_dissector_only(urlencoded_handle, tvb2, &fuzz_edt->pi,
					    fuzz_edt->tree, NULL);
		}
		CATCH_BOUNDS_AND_DISSECTOR_ERROR {
			caught2 = TRUE;
		}
		ENDTRY;
		(void) caught2;

		epan_dissect_reset(fuzz_edt);
	}

	return 0;
}
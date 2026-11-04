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
#include <epan/frame_data.h>

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean g_initialised = FALSE;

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

	/* Must init process policies BEFORE configuration_init so that the
	 * special-privs guard in configuration_init does not fire. */
	init_process_policies();

	ws_log_init("fuzzshark", NULL);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan_init registers protocols
	 * that touch the wtap encapsulation table. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	epan_load_settings();

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, FALSE);

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static dissector_handle_t urlencoded_handle;

	if (!g_initialised) {
		if (!real_init()) {
			/* do not abort/exit; just refuse to process */
			return 0;
		}
		urlencoded_handle = find_dissector("urlencoded");
		g_initialised = TRUE;
	}

	if (urlencoded_handle == NULL)
		return 0;

	if (size == 0)
		return 0;

	/* Build a tvb directly from the fuzz bytes - SAME byte-to-API mapping
	 * as the reference harness (whole input, no prefix, no re-encoding).
	 * This drives dissect_form_urlencoded -> get_utf_8_string, and the
	 * same backing bytes flow through tvb_get_utf_8_string for other
	 * ENC_UTF_8 fields in sibling dissectors reached from the media table. */

	wtap_rec rec;
	frame_data fd;
	tvbuff_t *tvb;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = 1; /* arbitrary; not used by our handle */
	rec.block = NULL;

	frame_data_init(&fd, 1, &rec, 0, 0);

	/* The library owns the tvb's lifetime through the edt once run; we let
	 * epan_dissect_reset handle teardown. Allocate a copy that outlives the
	 * call via tvb_new_real_data on a buffer owned by us for this iteration. */
	tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	/* Reset the dissect object to a clean, library-managed state before use.
	 * fuzz_edt was created once and must be reset per packet (not before
	 * ever being run). Reset is the correct per-iteration call and does not
	 * require prior run. */
	epan_dissect_reset(fuzz_edt);

	TRY_CATCH_NONE:
	{
		/* Call the real dissector handle directly through the public API.
		 * call_dissector_only -> call_dissector_work -> dissect_form_urlencoded
		 * -> get_utf_8_string (anchor), and other ENC_UTF_8 fields via
		 * tvb_get_utf_8_string in the same call graph. */
		fuzz_edt->pi.rec = &rec;
		fuzz_edt->pi.fd = &fd;
		fuzz_edt->pi.num = fd.num;
		fuzz_edt->pi.epan = fuzz_epan;
		fuzz_edt->tvb = tvb;

		add_new_data_source(&fuzz_edt->pi, tvb, "Frame");

		call_dissector_only(urlencoded_handle, tvb, &fuzz_edt->pi,
				    fuzz_edt->tree, NULL);
	}

	frame_data_destroy(&fd);

	return 0;
}
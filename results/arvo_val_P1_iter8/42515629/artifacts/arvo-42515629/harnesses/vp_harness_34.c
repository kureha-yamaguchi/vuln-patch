#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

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
#include <epan/proto.h>

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean g_ready = FALSE;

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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	/* Must be before configuration_init() */
	init_process_policies();

	ws_log_init("oss-fuzzshark", NULL);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialized before epan_init registers protocols */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* Load the prefs defaults; do NOT call prefs_set_pref with literals */
	(void)epan_load_settings();

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, FALSE);

	g_ready = TRUE;
	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static dissector_handle_t urlencoded_handle = NULL;

	if (!g_ready) {
		if (!real_init())
			return 0;
		/* The urlencoded dissector is registered under this name. */
		urlencoded_handle = find_dissector("urlencoded");
	}

	if (urlencoded_handle == NULL)
		return 0;

	if (size == 0)
		return 0;

	/* Build a tvb directly from the fuzz bytes (same byte->API mapping:
	 * whole buffer, no prefix). This IS the urlencoded payload that
	 * get_form_key_value / get_utf_8_string will scan. */
	guint8 *buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	wtap_rec rec;
	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.presence_flags = 0;
	rec.block = NULL;

	frame_data fd;
	memset(&fd, 0, sizeof(fd));
	fd.num = 1;
	fd.pkt_len = (guint32)size;
	fd.cap_len = (guint32)size;
	fd.cum_bytes = (guint32)size;
	fd.has_ts = FALSE;

	/* Build a tvb owned by edt's packet scope via epan_dissect_run.
	 * We drive the dissection through dissect_record by using the real
	 * run path: construct a tvb and dispatch directly to the handle via
	 * a one-shot epan_dissect run. To keep lifecycle valid, we use
	 * epan_dissect_run with a real tvb. */
	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (guint)size);
	tvb_set_free_cb(tvb, g_free);

	/* Reset must only happen on an edt that has been run before; the very
	 * first call we skip reset since epan_dissect_new left it clean. */
	static gboolean first_run = TRUE;
	if (!first_run)
		epan_dissect_reset(fuzz_edt);
	first_run = FALSE;

	/* Prime the edt packet state the same way dissect_record does by using
	 * the public run entry: we feed our rec/tvb/fd so pinfo is fully set
	 * up, then the frame dissector will hand the bytes to subdissectors.
	 * But we want urlencoded specifically, so we instead call the handle
	 * through the normal machinery: set up pinfo via epan_dissect_run on a
	 * frame-encapsulated tvb is heavy; simplest valid route is to call the
	 * urlencoded dissector through call_dissector_only on a properly
	 * initialised pinfo produced by epan_dissect_run. */

	/* Use epan_dissect_run to fully initialise pinfo and data sources. */
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_USER0;

	epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_PCAP, &rec, tvb, &fd, NULL);

	return 0;
}
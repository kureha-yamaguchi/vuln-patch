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

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;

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

static int g_initialized = 0;

static int
do_init(void)
{
	char *configuration_init_error;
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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("oss-fuzzshark", NULL);

	/* Required before configuration_init() to avoid fatal assert. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	/* wiretap must be initialised before epan_init registers protocols. */
	wtap_init(FALSE);

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* Read (default) preferences. */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int ok = 0;
	wtap_rec rec;
	frame_data fd;
	tvbuff_t *tvb;

	if (!g_initialized) {
		g_initialized = 1;
		ok = do_init();
	}
	if (!ok)
		return 0;

	if (size == 0)
		return 0;

	/*
	 * Mirror the reference harness byte->API mapping: the whole (data,size)
	 * is handed to the dissection chain as the packet payload of a single
	 * frame. We dissect via WSP over UDP encapsulation so that WSP ->
	 * media_type -> urlencoded (the PoC route) is reachable, and the
	 * media_type string table dispatch (dissector_try_string) drives
	 * get_utf_8_string / tvb_get_utf_8_string on packet-controlled lengths.
	 */

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_WSP_UDP_OVER;
	rec.block = NULL;

	/* Build the tvb from the raw fuzz bytes (library owns it via edt). */
	tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	frame_data_init(&fd, 1, &rec, 0, 0);

	frame_data_set_before_dissect(&fd, &fuzz_edt->pi.rel_ts, &fuzz_edt->pi.rel_ts, &fuzz_edt->pi.rel_ts);

	epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_PCAP, &rec, tvb, &fd, NULL);

	epan_dissect_reset(fuzz_edt);

	return 0;
}
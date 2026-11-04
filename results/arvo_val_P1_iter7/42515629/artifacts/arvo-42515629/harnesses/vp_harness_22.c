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

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;

/* A private wtap encapsulation number we own; we register WSP's handle on the
 * "wtap_encap" dissector table under this number so dissect_frame routes to WSP. */
#define FUZZ_ENCAP 147 /* WTAP_ENCAP_USER0 range; value only used internally */

static dissector_handle_t wsp_handle;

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
do_init(void)
{
	static gboolean inited = FALSE;
	char *configuration_init_error;
	char *err_msg = NULL;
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

	if (inited)
		return 0;
	inited = TRUE;

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("oss-fuzzshark", vcmdarg_err);

	/* MUST come before configuration_init() */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* Wiretap must be initialised before epan registers protocols that
	 * query encapsulation descriptions. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return -1;
	}

	/* Apply default prefs */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	(void)err_msg;

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();

	/* Obtain the WSP dissector handle and attach it to our private encap
	 * number so the frame dissector routes our tvb straight into WSP,
	 * reproducing the PoC path: frame -> wsp -> media_type -> urlencoded. */
	wsp_handle = find_dissector("wsp");
	if (wsp_handle != NULL) {
		dissector_add_uint("wtap_encap", FUZZ_ENCAP, wsp_handle);
	}

	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	epan_dissect_t *edt;
	wtap_rec rec;
	frame_data fdlocal;
	tvbuff_t *tvb;
	static guint32 framenum = 0;

	if (do_init() != 0)
		return 0;

	if (wsp_handle == NULL)
		return 0;

	if (size == 0)
		return 0;

	framenum++;

	/* Build a minimal packet record for a single frame. The payload is the
	 * raw fuzz bytes fed verbatim (same byte-to-API mapping as the reference
	 * harness: no prefix consumed, no re-encoding). */
	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = FUZZ_ENCAP;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;

	memset(&fdlocal, 0, sizeof(fdlocal));
	fdlocal.num = framenum;
	fdlocal.pkt_len = (guint32)size;
	fdlocal.cap_len = (guint32)size;
	fdlocal.file_off = 0;
	fdlocal.subnum = 0;
	fdlocal.has_ts = 0;
	fdlocal.pkt_encap = FUZZ_ENCAP;

	tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	epan_dissect_run(edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec, tvb, &fdlocal, NULL);

	epan_dissect_free(edt);
	tvb_free(tvb);

	return 0;
}
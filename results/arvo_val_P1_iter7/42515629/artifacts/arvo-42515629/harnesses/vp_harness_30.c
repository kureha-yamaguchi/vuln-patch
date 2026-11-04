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

#include "FuzzerInterface.h"

static epan_t          *fuzz_epan;
static epan_dissect_t  *fuzz_edt;
static int              g_encap = -1;   /* WSP-over-UDP encapsulation value */
static int              g_inited = 0;

/* ---- required epan boilerplate ---- */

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

	/* Must come before configuration_init() so privilege assertions pass. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
		return -1;
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan_init (frame registration
	 * calls into wtap encapsulation tables). */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return -1;
	}

	/* Load default prefs and apply. */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	prefs_apply_all();

	/* Resolve the WSP-over-UDP encapsulation dynamically to avoid
	 * depending on an enum name that may differ between versions. */
	g_encap = wtap_name_to_encap("wsp-udp");
	if (g_encap < 0)
		g_encap = wtap_name_to_encap("wsp");
	if (g_encap < 0) {
		/* Fallback: raw ip — still exercises the dissection chain,
		 * though the WSP route may need mutation to reach. */
		g_encap = wtap_name_to_encap("ip");
	}

	fuzz_epan = fuzzshark_epan_new();
	if (fuzz_epan == NULL) {
		fprintf(stderr, "epan_new failed\n");
		return -1;
	}

	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	if (fuzz_edt == NULL) {
		fprintf(stderr, "epan_dissect_new failed\n");
		return -1;
	}

	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	wtap_rec   rec;
	frame_data fd;
	tvbuff_t  *tvb;

	if (!g_inited) {
		if (real_init() != 0) {
			/* Can't do anything useful; just return so the fuzzer
			 * does not treat setup as a finding. */
			g_inited = 1;
			return 0;
		}
		g_inited = 1;
	}

	if (fuzz_epan == NULL || fuzz_edt == NULL)
		return 0;

	if (size == 0)
		return 0;
	if (size > 65535)
		size = 65535;

	/* Build an in-memory wtap record describing a WSP-over-UDP frame.
	 * The fuzz bytes are passed to the dissection chain unchanged, the
	 * same mapping the reference harness uses, so the recorded PoC
	 * (a WSP PDU that routes to urlencoded) stays valid. Mutations of
	 * the same bytes let other media dissectors (H2:
	 * tvb_get_utf_8_string on ENC_UTF_8 fields) be exercised. */
	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = WTAP_HAS_TS | WTAP_HAS_CAP_LEN;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = g_encap;

	memset(&fd, 0, sizeof(fd));
	fd.pkt_len = (guint32)size;
	fd.cap_len = (guint32)size;
	fd.file_off = 0;
	fd.subnum = 0;
	fd.num = 1;
	fd.has_ts = 1;
	fd.abs_ts.secs = 0;
	fd.abs_ts.nsecs = 0;

	frame_data_set_before_dissect(&fd, &fuzz_edt->pi.rel_ts, &fuzz_edt->pi.rel_ts, &fd);

	tvb = tvb_new_real_data(data, (guint)size, (gint)size);
	if (tvb == NULL)
		return 0;

	/* Drive the real dissection lifecycle. epan_dissect_run handles
	 * add_new_data_source, the frame dispatch, and all cleanup; it also
	 * resets the edt for reuse on the next call. */
	epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec,
	                 tvb, &fd, NULL);

	epan_dissect_reset(fuzz_edt);

	/* tvb is owned by the (now-reset) dissection; do not free it here. */
	return 0;
}
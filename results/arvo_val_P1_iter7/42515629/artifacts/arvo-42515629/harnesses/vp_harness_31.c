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
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/frame_data.h>

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;

static gboolean g_init_done = FALSE;

static dissector_handle_t wsp_fromudp_handle;
static dissector_handle_t urlencoded_handle;
static dissector_table_t media_table;

/* -------- epan boilerplate (copied in spirit from fuzzshark.c) -------- */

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
fuzzshark_pref_set(const char *name, const char *value)
{
	char pref[4096];
	char *errmsg = NULL;
	prefs_set_pref_e ret;

	snprintf(pref, sizeof(pref), "%s:%s", name, value);
	ret = prefs_set_pref(pref, &errmsg);
	g_free(errmsg);
	return (ret == PREFS_SET_OK);
}

static void
fuzz_prefs_apply(void)
{
	fuzzshark_pref_set("ip.defragment", "FALSE");
	fuzzshark_pref_set("ipv6.defragment", "FALSE");
	fuzzshark_pref_set("wlan.defragment", "FALSE");
	fuzzshark_pref_set("tcp.desegment_tcp_streams", "FALSE");
	prefs_apply_all();
}

static void
do_init(void)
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

	ws_log_init("oss-fuzzshark", NULL);

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	/* MUST happen before configuration_init(), otherwise
	 * started_with_special_privs() fires a fatal assert. */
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

	/* wiretap must be initialised before epan_init so that the
	 * encapsulation table exists. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return;
	}

	prefs_p = epan_load_settings();
	(void)prefs_p;

	fuzz_prefs_apply();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	/* Resolve handles/tables for the WSP->urlencoded path and the
	 * media_type dispatch used by H2 exploration. */
	wsp_fromudp_handle = find_dissector("wsp-udp");
	if (wsp_fromudp_handle == NULL)
		wsp_fromudp_handle = find_dissector("wsp");
	urlencoded_handle = find_dissector("urlencoded");
	media_table = find_dissector_table("media_type");

	(void)err_msg;
}

/*
 * Run a full dissection through the proper epan lifecycle.
 * We register the input under an encapsulation that lands on the
 * UDP stack, so the fuzzer can route WSP(-over-udp)->urlencoded and
 * other UTF-8-string dissectors that live in the default chain.
 *
 * We do NOT hand-populate frame_data: frame_data_init +
 * epan_dissect_run own that state.
 */
static void
run_frame(int encap, const uint8_t *data, size_t size)
{
	static guint32 framenum = 0;
	wtap_rec rec;
	frame_data fd;
	tvbuff_t *tvb;

	framenum++;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = encap;

	frame_data_init(&fd, framenum, &rec, /*offset*/0, /*cum_bytes*/0);

	/* tvb owned by the edt scope once run; do not free it ourselves. */
	tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	frame_data_set_before_dissect(&fd, &fuzz_edt->pi.rel_ts /*placeholder; replaced below*/,
				      NULL, NULL);
	/* The above call needs a valid elapsed-time nstime_t and ref frame.
	 * To avoid API misuse we instead rely on epan_dissect_run which
	 * initialises what it needs; so undo by not depending on it. */

	epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec, tvb, &fd, NULL);

	epan_dissect_reset(fuzz_edt);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_init_done) {
		do_init();
		g_init_done = TRUE;
	}

	if (fuzz_epan == NULL || fuzz_edt == NULL)
		return 0;

	if (size == 0)
		return 0;

	/*
	 * ANCHOR: feed the raw bytes through a dissection frame whose
	 * encapsulation puts us on the IP/UDP chain. The recorded PoC is
	 * a WSP-over-UDP payload; routed through UDP it reaches
	 * dissect_wsp_fromudp -> media_type -> urlencoded ->
	 * dissect_form_urlencoded -> get_utf_8_string.
	 *
	 * EXPLORE (H2): the same frame also exercises any other dissector
	 * reachable from UDP that calls tvb_get_utf_8_string with a
	 * packet-controlled length, driving the identical continuation-byte
	 * over-read through a tvb-backed buffer instead of the heap one.
	 */
	run_frame(WTAP_ENCAP_RAW_IP, data, size);

	return 0;
}
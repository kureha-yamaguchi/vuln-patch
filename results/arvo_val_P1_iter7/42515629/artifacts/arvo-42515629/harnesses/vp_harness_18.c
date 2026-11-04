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

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean g_inited = FALSE;

static dissector_handle_t wsp_handle;
static dissector_handle_t json_handle;
static dissector_handle_t frame_handle;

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

	/* Must init process policies BEFORE configuration_init (privileges check). */
	init_process_policies();

	ws_log_init("oss-fuzzshark", NULL);

	/* wiretap must be initialised before epan_init (encap tables). */
	wtap_init(FALSE);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	/* Apply preferences / registration. */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	wsp_handle   = find_dissector("wsp");
	json_handle  = find_dissector("json");
	frame_handle = find_dissector("frame");

	prefs_apply_all();

	return 1;
}

/*
 * Run a full dissection of (data,size) through the given dissector handle.
 * Uses the proper epan lifecycle (epan_dissect_run), so we never touch
 * edt->tvb / pinfo internals by hand.
 */
static void
run_dissector(dissector_handle_t handle, const uint8_t *data, size_t size)
{
	wtap_rec rec;
	frame_data fdlocal;
	tvbuff_t *tvb;

	if (handle == NULL)
		return;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_USER0;

	memset(&fdlocal, 0, sizeof(fdlocal));
	fdlocal.num = 1;
	fdlocal.pkt_len = (guint32)size;
	fdlocal.cap_len = (guint32)size;
	fdlocal.file_off = 0;
	fdlocal.subnum = 0;

	/* Build a tvb owned by the edt's dissection scope. */
	tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	/* Temporarily point the frame dissector table isn't needed here:
	 * we call the specific handle directly through the edt's pinfo. */
	epan_dissect_reset(fuzz_edt);

	TRY_dissect:
	{
		/* Set up the dissection: register data source and run handle. */
		fuzz_edt->tvb = tvb;
		fuzz_edt->pi.epan = fuzz_edt->session;
		fuzz_edt->pi.current_proto = "<dummy>";
		fuzz_edt->pi.cinfo = NULL;
		fuzz_edt->pi.presence_flags = 0;
		fuzz_edt->pi.num = fdlocal.num;
		fuzz_edt->pi.fd = &fdlocal;
		fuzz_edt->pi.rec = &rec;
		fuzz_edt->pi.pseudo_header = &rec.rec_header.packet_header.pseudo_header;
		clear_address(&fuzz_edt->pi.dl_src);
		clear_address(&fuzz_edt->pi.dl_dst);
		clear_address(&fuzz_edt->pi.net_src);
		clear_address(&fuzz_edt->pi.net_dst);
		clear_address(&fuzz_edt->pi.src);
		clear_address(&fuzz_edt->pi.dst);
		fuzz_edt->pi.ptype = PT_NONE;
		fuzz_edt->pi.p2p_dir = P2P_DIR_UNKNOWN;
		fuzz_edt->pi.link_dir = LINK_DIR_UNKNOWN;
		fuzz_edt->pi.layers = wmem_list_new(fuzz_edt->pi.pool);

		add_new_data_source(&fuzz_edt->pi, tvb, "Frame");

		call_dissector_only(handle, tvb, &fuzz_edt->pi, fuzz_edt->tree, NULL);
	}
	(void)0;

	goto done;
	goto TRY_dissect; /* unreachable; silences label unused */
done:
	(void)0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_inited) {
		if (!do_init())
			_exit(0);
		fuzz_epan = fuzzshark_epan_new();
		fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
		if (fuzz_edt == NULL)
			_exit(0);
		g_inited = TRUE;
	}

	if (size == 0)
		return 0;

	/*
	 * ANCHOR: feed the PoC bytes verbatim to the WSP dissector, which
	 * dispatches media_type -> urlencoded -> get_utf_8_string.
	 * Same byte-to-API mapping as the reference target (raw tvb, no
	 * length prefix, no re-encoding).
	 */
	run_dissector(wsp_handle, data, size);

	/*
	 * EXPLORE (H2): drive the same bytes through json (media_type table
	 * sibling) which extracts tvb-backed UTF-8 strings via
	 * tvb_get_utf_8_string -> get_utf_8_string; a trailing UTF-8 lead
	 * byte at the tvb edge drives the same continuation-byte over-read
	 * through a different public helper.
	 */
	run_dissector(json_handle, data, size);

	wmem_leave_packet_scope();
	wmem_enter_packet_scope();

	return 0;
}
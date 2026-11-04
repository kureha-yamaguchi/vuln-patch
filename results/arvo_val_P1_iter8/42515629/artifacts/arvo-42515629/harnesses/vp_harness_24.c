#include <config.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/exceptions.h>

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
#include <epan/packet_info.h>
#include <epan/proto.h>

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean g_ready = FALSE;

/* Dissector handles we try to route the fuzz bytes into. */
static dissector_handle_t h_urlencoded;
static dissector_handle_t h_json;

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

	/* Logging: send everything to stderr, don't let it be fatal. */
	ws_log_init("oss-fuzzshark", NULL);

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	/* Privileges MUST be initialised before configuration_init(). */
	init_process_policies();
	relinquish_special_privs_perm();

	configuration_init_error = configuration_init("oss-fuzzshark", NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan_init (encap tables). */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	epan_load_settings();

	/* Turn off reassembly/desegmentation that would require multiple frames. */
	{
		char *errmsg = NULL;
		prefs_set_pref("tcp.desegment_tcp_streams:FALSE", &errmsg);
		g_free(errmsg); errmsg = NULL;
		prefs_set_pref("ip.defragment:FALSE", &errmsg);
		g_free(errmsg); errmsg = NULL;
		prefs_set_pref("ipv6.defragment:FALSE", &errmsg);
		g_free(errmsg); errmsg = NULL;
	}
	prefs_apply_all();

	h_urlencoded = find_dissector("urlencoded");
	h_json       = find_dissector("json");

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/*
 * Drive the fuzz bytes into a dissector by hand, using the real
 * call_dissector_with_data path (which reaches call_dissector_work ->
 * call_dissector_through_handle -> the chosen dissector). The dissector's
 * ENC_UTF_8 / urlencoded string handling reaches get_utf_8_string /
 * tvb_get_utf_8_string with the same trailing-lead-byte assumption.
 *
 * We feed (data,size) straight into tvb_new_real_data with NO re-encoding,
 * preserving the reference harness's byte->API mapping so the recorded PoC
 * remains a valid seed.
 */
static void
run_one_dissector(dissector_handle_t handle, const uint8_t *data, size_t size)
{
	tvbuff_t *tvb;
	frame_data fd;
	wtap_rec rec;

	if (handle == NULL)
		return;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;

	memset(&fd, 0, sizeof(fd));
	fd.num = 1;
	fd.pkt_len = (guint32)size;
	fd.cap_len = (guint32)size;
	fd.tsprec = 0;
	fd.flags.encoding = PACKET_CHAR_ENC_CHAR_ASCII;

	/* Reset per-packet dissect state (edt was created at init). */
	epan_dissect_reset(fuzz_edt);

	/* Prepare the packet_info the way dissect_record would, minimally. */
	fuzz_edt->pi.epan = fuzz_epan;
	fuzz_edt->pi.current_proto = "<fuzz>";
	fuzz_edt->pi.cinfo = NULL;
	fuzz_edt->pi.presence_flags = 0;
	fuzz_edt->pi.num = fd.num;
	fuzz_edt->pi.fd = &fd;
	fuzz_edt->pi.rec = &rec;
	fuzz_edt->pi.pseudo_header = &rec.rec_header.packet_header.pseudo_header;
	fuzz_edt->pi.data_src = NULL;
	fuzz_edt->pi.ptype = PT_NONE;
	fuzz_edt->pi.p2p_dir = P2P_DIR_UNKNOWN;
	fuzz_edt->pi.link_dir = LINK_DIR_UNKNOWN;
	fuzz_edt->pi.layers = wmem_list_new(fuzz_edt->pi.pool);
	nstime_set_zero(&fuzz_edt->pi.abs_ts);
	nstime_set_zero(&fuzz_edt->pi.rel_ts);

	/* tvb owned by the edt scope; added as data source. */
	tvb = tvb_new_real_data(data, (guint)size, (guint)size);
	fuzz_edt->tvb = tvb;

	TRY {
		add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz Data");
		/* match_string NULL -> urlencoded uses value branch anyway;
		 * this drives get_utf_8_string on key/value and the ENC_UTF_8
		 * string extraction paths inside the target dissector. */
		fuzz_edt->pi.match_string = NULL;
		call_dissector_with_data(handle, tvb, &fuzz_edt->pi,
		                         fuzz_edt->tree, NULL);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERROR {
		/* swallow protocol exceptions; a real memory bug is caught
		 * by the sanitizer before any exception is thrown. */
	}
	ENDTRY;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_ready) {
		if (!real_init())
			return 0;
		g_ready = TRUE;
	}

	if (fuzz_edt == NULL)
		return 0;

	/*
	 * ANCHOR: feed the raw bytes (same mapping as the reference harness)
	 * into the urlencoded dissector -> get_utf_8_string on key/value.
	 */
	run_one_dissector(h_urlencoded, data, size);

	/*
	 * EXPLORE (H2): drive the SAME raw bytes into the JSON dissector,
	 * which performs ENC_UTF_8 string extraction via tvb_get_utf_8_string
	 * -> the same get_utf_8_string scanner, along a different wrapper and
	 * caller offset than the urlencoded path the PoC exercised.
	 */
	run_one_dissector(h_json, data, size);

	return 0;
}
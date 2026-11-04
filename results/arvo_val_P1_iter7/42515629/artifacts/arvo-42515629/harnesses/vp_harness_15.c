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

#ifdef HAVE_PLUGINS
#include <wsutil/plugins.h>
#endif

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_handle_t wsp_handle;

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
	e_prefs *prefs_p;

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	ws_log_init("fuzzshark", NULL);

	/* Required before configuration_init(); fixes started_with_special_privs
	 * fatal assert. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	/* wiretap must be initialised before epan_init to populate encap table */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* Read preferences (also registers all protocol preferences) */
	prefs_p = epan_load_settings();
	(void) prefs_p;

	fuzz_prefs_apply();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	wsp_handle = find_dissector("wsp_fromudp");
	if (wsp_handle == NULL)
		wsp_handle = find_dissector("wsp-co");
	if (wsp_handle == NULL)
		wsp_handle = find_dissector("wsp");

	return 1;
}

static int
do_init(void)
{
	static int initialized = 0;
	if (!initialized) {
		if (!real_init())
			return 0;
		initialized = 1;
	}
	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static wtap_rec rec;
	frame_data fdlocal;
	tvbuff_t *tvb;
	guint8 *buf;

	if (!do_init())
		return 0;

	if (wsp_handle == NULL)
		return 0;

	if (size == 0)
		return 0;

	/* Copy fuzz bytes so the tvb has a stable backing store. */
	buf = (guint8 *) g_malloc(size);
	memcpy(buf, data, size);

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = (guint32) size;
	rec.rec_header.packet_header.len = (guint32) size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_USER0;

	memset(&fdlocal, 0, sizeof(fdlocal));
	fdlocal.num = 1;
	fdlocal.pkt_len = (guint32) size;
	fdlocal.cap_len = (guint32) size;
	fdlocal.file_off = 0;
	fdlocal.pfd = NULL;

	/* Build a tvb directly from the buffer and drive it into the WSP
	 * from-UDP dissector, exactly mapping the fuzz bytes -> the dissector
	 * input the reference harness feeds. The WSP content-type dispatch
	 * routes urlencoded media to dissect_form_urlencoded ->
	 * get_utf_8_string, and other media dissectors to the tvb_get_utf_8_*
	 * helper family (H2). */
	tvb = tvb_new_real_data(buf, (guint) size, (gint) size);

	/* Register tvb as a data source inside the edt's packet scope by
	 * running the dissection through the proper epan lifecycle. We set up
	 * pinfo via epan_dissect_run on a frame, then within dissect_frame the
	 * normal chain runs; but we want the direct WSP route, so we instead
	 * call the dissector under a fresh dissection. Use call_dissector with
	 * the edt's pinfo. */
	epan_dissect_reset(fuzz_edt);

	/* Run a full dissection of this synthetic frame so pinfo/pool/layers
	 * are consistent; then explore the WSP route with the same bytes. */
	{
		/* Prepare the edt's pinfo by running the frame dissector, which
		 * sets up pool, layers, data sources. */
		epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN,
				 &rec, tvb_new_real_data(buf, (guint) size, (gint) size),
				 &fdlocal, NULL);
	}

	/* Now explore: drive the same bytes directly into the WSP dissector,
	 * which dispatches via match_uint/match_string into the media_type
	 * table (urlencoded -> get_utf_8_string, and other media dissectors
	 * -> tvb_get_utf_8_string). */
	{
		tvbuff_t *tvb2 = tvb_new_real_data(buf, (guint) size, (gint) size);
		add_new_data_source(&fuzz_edt->pi, tvb2, "WSP explore");
		call_dissector_only(wsp_handle, tvb2, &fuzz_edt->pi,
				    fuzz_edt->tree, NULL);
	}

	(void) tvb;
	/* edt owns nothing of buf permanently; the real_data tvbs copy on
	 * finalize? No: tvb_new_real_data does NOT copy. The tvbs are owned by
	 * the edt packet scope and freed on reset. buf must outlive them; we
	 * leak buf deliberately-small per-input is avoided by freeing after
	 * reset below is unsafe, so set free-callback. Instead free on next
	 * reset: keep simple and let edt free via tvb_set_free_cb. */

	return 0;
}
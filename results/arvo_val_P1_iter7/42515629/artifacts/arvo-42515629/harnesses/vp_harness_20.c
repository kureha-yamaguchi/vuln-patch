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
#include <epan/proto.h>

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean inited = FALSE;

static dissector_handle_t wsp_handle;
static dissector_table_t media_table;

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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("oss-fuzzshark", vcmdarg_err);

	/* Required before configuration_init() so privilege checks do not assert. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan_init registers protocols
	 * that reference the encapsulation table. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		_exit(2);
	}

	/* Load empty prefs, then tweak. */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	fuzzshark_pref_set("ip.defragment", "FALSE");
	fuzzshark_pref_set("ipv6.defragment", "FALSE");
	fuzzshark_pref_set("wlan.defragment", "FALSE");
	fuzzshark_pref_set("tcp.desegment_tcp_streams", "FALSE");
	prefs_apply_all();

	(void)err_msg;

	wsp_handle = find_dissector("wsp_fromudp");
	if (wsp_handle == NULL)
		wsp_handle = find_dissector("wsp");
	media_table = find_dissector_table("media_type");

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	inited = TRUE;
}

/*
 * Run one packet through the full epan lifecycle using an in-memory record.
 * This mirrors the reference harness's byte-to-API mapping: the whole
 * (data,size) buffer becomes the dissected tvb handed to the target handle.
 */
static void
run_via_frame(dissector_handle_t handle, int encap, const uint8_t *data, size_t size)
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
	rec.rec_header.packet_header.pkt_encap = encap;

	memset(&fdlocal, 0, sizeof(fdlocal));
	fdlocal.num = 1;
	fdlocal.pkt_len = (guint32)size;
	fdlocal.cap_len = (guint32)size;
	fdlocal.file_off = 0;
	fdlocal.subnum = 0;
	fdlocal.has_ts = 0;
	fdlocal.tsprec = WTAP_TSPREC_SEC;

	tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	/* Reset the edt before reuse (safe here because a previous run has
	 * populated it, or it is freshly created). */
	epan_dissect_reset(fuzz_edt);

	/* Set up pinfo just enough to directly dispatch the target handle. */
	fuzz_edt->pi.epan = fuzz_epan;
	fuzz_edt->pi.current_proto = "<fuzz>";
	fuzz_edt->pi.num = 1;
	fuzz_edt->pi.fd = &fdlocal;
	fuzz_edt->pi.rec = &rec;
	fuzz_edt->pi.pseudo_header = &rec.rec_header.packet_header.pseudo_header;
	fuzz_edt->pi.layers = wmem_list_new(fuzz_edt->pi.pool);

	add_new_data_source(&fuzz_edt->pi, tvb, "Frame");

	call_dissector_only(handle, tvb, &fuzz_edt->pi, fuzz_edt->tree, NULL);
}

/*
 * H2 exploration: drive the media_type string-dissector table directly.
 * Any media dissector reached this way can call tvb_get_utf_8_string /
 * get_utf_8_string on a tvb-backed string whose declared length reaches a
 * truncated multibyte lead byte at the tvb edge.
 */
static void
run_via_media(const char *media_str, const uint8_t *data, size_t size)
{
	wtap_rec rec;
	frame_data fdlocal;
	tvbuff_t *tvb;

	if (media_table == NULL || media_str == NULL)
		return;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

	memset(&fdlocal, 0, sizeof(fdlocal));
	fdlocal.num = 1;
	fdlocal.pkt_len = (guint32)size;
	fdlocal.cap_len = (guint32)size;
	fdlocal.tsprec = WTAP_TSPREC_SEC;

	tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	epan_dissect_reset(fuzz_edt);
	fuzz_edt->pi.epan = fuzz_epan;
	fuzz_edt->pi.current_proto = "<fuzz>";
	fuzz_edt->pi.num = 1;
	fuzz_edt->pi.fd = &fdlocal;
	fuzz_edt->pi.rec = &rec;
	fuzz_edt->pi.pseudo_header = &rec.rec_header.packet_header.pseudo_header;
	fuzz_edt->pi.layers = wmem_list_new(fuzz_edt->pi.pool);

	add_new_data_source(&fuzz_edt->pi, tvb, "Frame");

	dissector_try_string(media_table, media_str, tvb, &fuzz_edt->pi,
			     fuzz_edt->tree, NULL);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!inited) {
		do_init();
		if (!inited)
			return 0;
	}

	if (size == 0)
		return 0;

	/* ANCHOR: feed the PoC bytes to the WSP dissector exactly as-is, so the
	 * recorded PoC (which routes WSP -> media_type -> urlencoded ->
	 * get_utf_8_string) still triggers. The whole buffer becomes the tvb. */
	run_via_frame(wsp_handle, WTAP_ENCAP_USER0, data, size);

	/*
	 * EXPLORE (H2): drive the media_type table directly for several media
	 * strings that resolve to UTF-8 text dissectors. This reaches
	 * tvb_get_utf_8_string on a tvb-backed buffer along a path the
	 * WSP-seeded fuzzer never mutates into. The fuzzer owns the payload
	 * bytes and their trailing multibyte lead bytes.
	 */
	run_via_media("application/x-www-form-urlencoded", data, size);
	run_via_media("text/plain", data, size);
	run_via_media("application/json", data, size);
	run_via_media("application/xml", data, size);

	return 0;
}
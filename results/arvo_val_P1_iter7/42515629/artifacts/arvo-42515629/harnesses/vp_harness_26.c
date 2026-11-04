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

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static gboolean inited = FALSE;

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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("oss-fuzzshark", vcmdarg_err);

	/* Required before configuration_init() to avoid the special-privs
	 * fatal assert in privileges.c. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n",
			configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan registers protocols that
	 * query the encapsulation table. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return;
	}

	/* Read (default) preferences. */
	prefs_p = epan_load_settings();
	(void) prefs_p;

	fuzz_prefs_apply();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	fuzz_epan = fuzzshark_epan_new();

	inited = TRUE;
}

/*
 * Drive a buffer (data,size) into the given media_type media_str entry.
 * We build a small tvb from the bytes, create a fresh epan_dissect_t, set up a
 * minimal packet_info, then call dissector_try_string on the media_type table.
 * This reaches dissector_try_string_new -> call_dissector_work ->
 * dissect_form_urlencoded -> get_utf_8_string for urlencoded, and the
 * urlencoded dissector decodes key/value with get_utf_8_string on a
 * heap-backed buffer; other media dissectors (json etc.) exercise
 * tvb_get_utf_8_string on tvb-backed strings (H2).
 */
static void
run_media(const char *media_str, const uint8_t *data, size_t size)
{
	dissector_table_t media_table;
	epan_dissect_t *edt;
	tvbuff_t *tvb;
	frame_data fd;
	wtap_rec rec;
	static guint32 framenum = 0;

	media_table = find_dissector_table("media_type");
	if (media_table == NULL)
		return;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = (guint32) size;
	rec.rec_header.packet_header.len = (guint32) size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_NONE;

	memset(&fd, 0, sizeof(fd));
	frame_data_init(&fd, ++framenum, &rec, 0, 0);

	edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	frame_data_set_before_dissect(&fd, &edt->session->prov.ref_time, NULL, NULL);

	tvb = tvb_new_real_data(data, (guint) size, (gint) size);

	/* Set up packet_info the same way epan does for a run, minimally. */
	edt->pi.epan = edt->session;
	edt->pi.current_proto = "fuzz";
	edt->pi.fd = &fd;
	edt->pi.rec = &rec;
	edt->pi.num = fd.num;
	edt->pi.pseudo_header = &rec.rec_header.packet_header.pseudo_header;
	edt->pi.layers = wmem_list_new(edt->pi.pool);
	edt->tvb = tvb;

	add_new_data_source(&edt->pi, tvb, "Fuzz Data");

	/* Route into media_type table; if media_str matches urlencoded or
	 * another UTF-8 decoding media dissector we reach the region. */
	dissector_try_string(media_table, media_str, tvb, &edt->pi,
			     edt->tree, NULL);

	epan_dissect_free(edt);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char *media_candidates[] = {
		"application/x-www-form-urlencoded",
		"application/json",
		"text/json",
		"text/plain",
	};
	size_t i;

	if (!inited) {
		do_init();
		if (!inited)
			return 0;
	}

	if (size == 0)
		return 0;

	/*
	 * ANCHOR: feed the whole (data,size) to the urlencoded media
	 * dissector unchanged — this is the exact byte-to-API mapping that
	 * makes the recorded WSP->urlencoded PoC payload (the key/value
	 * bytes) reach get_utf_8_string. The PoC bytes are fed as the raw
	 * tvb payload with no prefix or re-encoding.
	 */
	run_media("application/x-www-form-urlencoded", data, size);

	/*
	 * EXPLORE (H2): drive the same bytes through other media_type
	 * dissectors that build tvb-backed UTF-8 strings via
	 * tvb_get_utf_8_string, so the fuzzer's mutations can land a UTF-8
	 * lead byte (0xc2..0xf4) at the tvb edge for the sibling helper.
	 */
	for (i = 0; i < sizeof(media_candidates) / sizeof(media_candidates[0]); i++) {
		run_media(media_candidates[i], data, size);
	}

	return 0;
}
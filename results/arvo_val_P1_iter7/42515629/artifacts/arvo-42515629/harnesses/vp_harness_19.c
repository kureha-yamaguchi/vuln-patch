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
#include <epan/dissectors/packet-http.h>

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static gboolean inited = FALSE;

static dissector_handle_t urlencoded_handle;
static dissector_table_t  media_table;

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
	ws_log_init("fuzzshark", vcmdarg_err);

	/* Required ordering: init process policies BEFORE configuration_init. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	/* Initialise wiretap BEFORE epan_init so wtap tables exist. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		_exit(0);
	}

	/* Load preferences. */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	read_prefs_file(NULL, NULL, NULL, NULL);

	fuzzshark_pref_set("ip.defragment", "FALSE");
	fuzzshark_pref_set("ipv6.defragment", "FALSE");
	fuzzshark_pref_set("wlan.defragment", "FALSE");
	fuzzshark_pref_set("tcp.desegment_tcp_streams", "FALSE");

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();

	urlencoded_handle = find_dissector("urlencoded");
	media_table = find_dissector_table("media_type");

	(void)err_msg;
	inited = TRUE;
}

/*
 * Run a dissector handle over a tvb built from (data,size), using the
 * proper epan_dissect lifecycle (create/run/free per input).
 *
 * We drive via the media_type dissector_table so that dissect_form_urlencoded
 * / get_utf_8_string are reached with match_string set, exactly as in the
 * PoC's WSP->media_type->urlencoded path, but through a direct table lookup.
 */
static void
run_media_type(const char *media_str, const uint8_t *data, size_t size)
{
	epan_dissect_t *edt;
	tvbuff_t *tvb;
	wtap_rec rec;
	frame_data fd;
	http_message_info_t message_info;

	if (media_table == NULL)
		return;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

	memset(&fd, 0, sizeof(fd));
	fd.pkt_len = (guint32)size;
	fd.cap_len = (guint32)size;
	fd.num = 1;

	edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	/* tvb_new_real_data owned/managed by edt pool via add_new_data_source */
	tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	message_info.type = HTTP_OTHERS;
	message_info.media_str = media_str;
	message_info.data = NULL;

	/* Set up pinfo minimally. epan_dissect_new created pi already. */
	edt->pi.epan = fuzz_epan;
	edt->pi.rec = &rec;
	edt->pi.fd = &fd;

	add_new_data_source(&edt->pi, tvb, "Fuzz Data");

	TRY_CALL(edt, media_str, tvb, &message_info);

	epan_dissect_free(edt);
}

/* Use the library's exception machinery via a helper that avoids TRY macros
 * not visible here: call dissector_try_string_new which internally runs the
 * dissector; exceptions are caught inside epan's call_dissector_work only for
 * some cases, so wrap nothing and let ASAN over-read surface. */
static void
TRY_CALL(epan_dissect_t *edt, const char *media_str, tvbuff_t *tvb,
	 http_message_info_t *message_info)
{
	dissector_try_string_new(media_table, media_str, tvb,
				 &edt->pi, edt->tree, TRUE, message_info);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!inited)
		do_init();

	if (size == 0)
		return 0;

	/*
	 * ANCHOR: feed the PoC bytes verbatim as the media_type payload for
	 * "application/x-www-form-urlencoded", which routes directly into
	 * dissect_form_urlencoded -> get_utf_8_string (both key and value),
	 * the same site family as the PoC's WSP->media_type->urlencoded path.
	 *
	 * The fuzzer owns the whole input; a trailing truncated UTF-8 lead
	 * byte (0xc2..0xf4) in the key or value drives the continuation-byte
	 * over-read.
	 */
	run_media_type("application/x-www-form-urlencoded", data, size);

	/*
	 * EXPLORE (H2): route the same bytes through other media types whose
	 * dissectors hand tvb-backed strings into get_utf_8_string, so the
	 * fuzzer's mutations exercise the tvb-backed string path too.
	 */
	run_media_type("text/plain", data, size);
	run_media_type("application/json", data, size);

	return 0;
}
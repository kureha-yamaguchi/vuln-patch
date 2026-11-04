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

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

/*
 * Sibling-bug harness for the heap-buffer-overflow READ in
 * get_utf_8_string() (epan/charsets.c), reached via
 * dissect_form_urlencoded() in packet-http-urlencoded.c.
 *
 * Root cause: get_utf_8_string() is handed a (ptr, length) pair where
 * the NUL-terminated buffer allocated by get_form_key_value() can be
 * shorter than the 'length' argument computed from tvb offsets, so the
 * UTF-8 scanner reads past the end of the malloc'd key/value buffer.
 *
 * The recorded PoC reached the urlencoded dissector through WSP over UDP.
 * This harness takes the *most direct* route instead: it feeds the fuzz
 * bytes straight into the "media_type" / urlencoded handle, so that the
 * same key/value parsing + UTF-8 decoding runs on arbitrary mutated
 * content without the WSP/UDP framing in the way. Different call path,
 * same crash site.
 */

#define EPAN_INIT_FAIL 2

static epan_t        *fuzz_epan;
static epan_dissect_t *fuzz_edt;

static dissector_handle_t urlencoded_handle;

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

static int
fuzz_initialized = 0;

static int
fuzz_init(void)
{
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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("fuzzshark", NULL);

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

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return EPAN_INIT_FAIL;
	}

	prefs_p = epan_load_settings();
	(void)prefs_p;

	fuzz_prefs_apply();

	/*
	 * Find the urlencoded dissector. Its filter/registration name is
	 * "urlencoded-form" (protocol filter name of the HTTP urlencoded
	 * form dissector). find_dissector() takes the dissector short
	 * registration name.
	 */
	urlencoded_handle = find_dissector("urlencoded-form");
	if (urlencoded_handle == NULL) {
		/* Fall back to a couple of alternative registration spellings. */
		urlencoded_handle = find_dissector("urlencoded");
	}

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	wtap_rec rec;
	frame_data fd;
	tvbuff_t *tvb;
	guint8 *buf;

	if (!fuzz_initialized) {
		if (fuzz_init() != 0) {
			/* If epan failed to init, nothing we can do. */
			return 0;
		}
		fuzz_initialized = 1;
	}

	if (urlencoded_handle == NULL) {
		/* Dissector not found; cannot exercise target. */
		return 0;
	}

	if (size == 0)
		return 0;

	/*
	 * Feed the raw fuzz bytes directly as the urlencoded form body.
	 * This keeps the recorded PoC valid as a seed (we pass the whole
	 * (data,size) buffer unmodified, no length prefix, no re-encoding)
	 * while taking a more direct path into dissect_form_urlencoded()
	 * than the WSP-over-UDP route the PoC originally used.
	 */
	buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len = (guint32)size;

	memset(&fd, 0, sizeof(fd));
	fd.pkt_len = (guint32)size;
	fd.cap_len = (guint32)size;
	fd.file_off = 0;
	fd.subnum = 0;
	fd.has_ts = 0;

	tvb = tvb_new_real_data(buf, (guint)size, (gint)size);

	/* Prepare the dissection context. */
	epan_dissect_reset(fuzz_edt);

	TRY {
		tvb_set_free_cb(tvb, g_free);

		/*
		 * Call the urlencoded dissector directly. This drives
		 * call_dissector -> call_dissector_work ->
		 * call_dissector_through_handle -> dissect_form_urlencoded ->
		 * get_form_key_value / get_utf_8_string, which is the crash
		 * region, without requiring WSP/UDP framing.
		 */
		call_dissector(urlencoded_handle, tvb, &fuzz_edt->pi, fuzz_edt->tree);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
		/* Dissector threw a normal exception; not a sanitizer crash. */
	}
	ENDTRY;

	return 0;
}
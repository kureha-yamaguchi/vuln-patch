#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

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
#include <epan/wmem_scopes.h>

#include <wsutil/plugins.h>

/*
 * H2 harness: drive bytes into the media_type dissector table so that a
 * urlencoded (or other UTF-8 decoding) dissector is reached and
 * get_utf_8_string / tvb_get_utf_8_string walk a buffer whose declared
 * length extends past the readable extent.
 *
 * Route taken: build a tvb directly from the fuzz bytes and call
 * dissector_try_string on the "media_type" table with "application/
 * x-www-form-urlencoded" as the match string.  This re-uses the exact
 * bytes-to-API mapping (raw payload, no re-encoding) that the PoC was
 * shaped for, but enters urlencoded through a different path than the
 * WSP-seeded reference harness, and also lets mutations select other
 * media-type subdissectors that call the tvb_get_utf_8_string family.
 */

static const struct packet_provider_funcs funcs;

static const nstime_t *
fuzz_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static const struct packet_provider_funcs funcs = {
	fuzz_get_frame_ts,
	NULL,
	NULL,
	NULL
};

static epan_t *fuzz_epan;
static gboolean fuzz_initialized = FALSE;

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

static void
fuzz_init_once(void)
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

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	g_free(configuration_init_error);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return;
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	prefs_p = epan_load_settings();
	(void)prefs_p;

	fuzzshark_pref_set("ip.defragment", "FALSE");
	fuzzshark_pref_set("ipv6.defragment", "FALSE");
	fuzzshark_pref_set("wlan.defragment", "FALSE");
	fuzzshark_pref_set("tcp.desegment_tcp_streams", "FALSE");
	prefs_apply_all();

	fuzz_epan = epan_new(NULL, &funcs);

	fuzz_initialized = TRUE;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const char *const media_names[] = {
		"application/x-www-form-urlencoded",
		"text/plain",
		"application/json",
		"application/xml",
	};

	if (!fuzz_initialized) {
		fuzz_init_once();
		if (!fuzz_initialized)
			return 0;
	}
	if (fuzz_epan == NULL)
		return 0;

	if (size < 1)
		return 0;

	/* Carve a selector byte to vary which media-type subdissector we hit;
	 * the fuzzer owns it. The rest of the bytes are the raw payload passed
	 * verbatim into the tvb (same mapping the PoC expects). */
	guint sel = data[0] % (guint)(sizeof(media_names) / sizeof(media_names[0]));
	const char *media_str = media_names[sel];

	const uint8_t *payload = data + 1;
	int payload_len = (int)(size - 1);

	dissector_table_t media_table = find_dissector_table("media_type");
	if (media_table == NULL)
		return 0;

	epan_dissect_t *edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	if (edt == NULL)
		return 0;

	tvbuff_t *tvb = tvb_new_real_data(payload, (guint)payload_len,
					  (gint)payload_len);
	if (tvb == NULL) {
		epan_dissect_free(edt);
		return 0;
	}

	add_new_data_source(&edt->pi, tvb, "Fuzz Data");

	volatile http_message_info_t message_info;
	message_info.type = SIP_DATA; /* harmless placeholder */
	message_info.media_str = media_str;
	message_info.data = NULL;

	TRY {
		dissector_try_string(media_table, media_str, tvb, &edt->pi,
				     edt->tree, (void *)&message_info);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
		/* swallow normal dissection exceptions; ASAN over-reads are
		 * not exceptions and will still abort as desired. */
	}
	ENDTRY;

	epan_dissect_free(edt);
	return 0;
}
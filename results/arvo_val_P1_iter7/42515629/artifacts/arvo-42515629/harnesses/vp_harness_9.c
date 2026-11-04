/* fuzzshark.c — H2 harness: drive bytes into the media_type/urlencoded chain
 * so get_utf_8_string (reached via dissect_form_urlencoded and the
 * tvb_get_utf_8_string helper family) sees a UTF-8 lead byte at the buffer
 * edge with no readable continuation byte.
 *
 * We reuse the reference harness's init and byte-to-API mapping: the fuzz
 * bytes become the tvb payload handed to the media_type dissector table with
 * match_string "application/x-www-form-urlencoded", exactly the path the PoC
 * exercises, while the fuzzer owns the trailing bytes (the lead byte at the
 * edge).
 */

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

#ifdef HAVE_PLUGINS
#include <wsutil/plugins.h>
#endif

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_table_t media_table;

static const char *MEDIA_STR = "application/x-www-form-urlencoded";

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
real_init(void)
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
	e_prefs *prefs_p;

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("fuzzshark", vcmdarg_err);

	/* Required ordering: privileges policy BEFORE configuration_init(). */
	init_process_policies();
	relinquish_special_privs_perm();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n",
		    configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan_init registers protocols
	 * that query the encapsulation table. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return -1;
	}

	/* Build the real preferences/protocol state. */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	fuzz_prefs_apply();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	media_table = find_dissector_table("media_type");

	return 0;
}

static int
ensure_init(void)
{
	static int inited = 0;
	static int ok = 0;
	if (!inited) {
		inited = 1;
		ok = (real_init() == 0);
	}
	return ok;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!ensure_init())
		return 0;
	if (media_table == NULL)
		return 0;
	if (size == 0)
		return 0;

	/* Build an in-memory tvb straight from the fuzz bytes (same mapping as
	 * the reference harness: the whole buffer is the payload, no length
	 * prefix, no re-encoding). */
	tvbuff_t *tvb = tvb_new_real_data(data, (guint)size, (gint)size);
	if (tvb == NULL)
		return 0;

	/* Reset the reusable edt and register the tvb as a data source so the
	 * dissectors and proto tree have a consistent packet scope. */
	epan_dissect_reset(fuzz_edt);

	volatile int exception_caught = 0;

	TRY {
		add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz Data");

		/* Route #1: match_string path — exactly the WSP->urlencoded
		 * dispatch the PoC used, but entered directly through the
		 * media_type table so the fuzzer starts inside the right
		 * dialect. The decoded key/value drives dissect_form_urlencoded
		 * -> get_utf_8_string with length = next_offset - offset. */
		dissector_try_string(media_table, MEDIA_STR, tvb,
		    &fuzz_edt->pi, fuzz_edt->tree, NULL);
	} CATCH_ALL {
		exception_caught = 1;
	} ENDTRY;

	(void)exception_caught;

	/* Route #2 (exploration): re-drive the SAME parsed bytes through the
	 * media_type table a second time with a trailing single byte sliced
	 * off, so the fuzzer can easily discover inputs where the last byte of
	 * the key/value lands on a UTF-8 lead byte (0xc2..0xf4) with no
	 * continuation byte available — the tvb-backed over-read of H2. */
	if (size >= 2) {
		tvbuff_t *tvb2 = tvb_new_real_data(data, (guint)(size - 1),
		    (gint)(size - 1));
		if (tvb2 != NULL) {
			TRY {
				add_new_data_source(&fuzz_edt->pi, tvb2,
				    "Fuzz Data Truncated");
				dissector_try_string(media_table, MEDIA_STR,
				    tvb2, &fuzz_edt->pi, fuzz_edt->tree, NULL);
			} CATCH_ALL {
			} ENDTRY;
		}
	}

	/* Do not tvb_free: the tvbs are owned by the data source list on the
	 * edt's packet scope and will be released by epan_dissect_reset on the
	 * next call. */
	return 0;
}
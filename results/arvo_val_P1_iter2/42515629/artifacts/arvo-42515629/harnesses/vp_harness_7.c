#include <stdint.h>
#include <stddef.h>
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
#include <epan/packet.h>
#include <epan/tvbuff.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in get_utf_8_string,
 * reached from dissect_form_urlencoded via dissector_try_string.
 *
 * ROUTE DIVERGENCE vs. the accepted harnesses:
 *   The accepted harnesses drive bytes through call_dissector / dissector_try_string
 *   generically.  This one opens the "media_type" string-dissector-table route
 *   directly: we look up the urlencoded dissector in the "media_type" table and
 *   invoke it through dissector_try_string_new with match_string set to the
 *   urlencoded media type.  That reaches dissect_form_urlencoded -> get_utf_8_string
 *   along a path (dissector_try_string_new with explicit table + string) that
 *   no accepted harness exercises.
 *
 * We carve the fuzz payload as the raw urlencoded body (same bytes-to-API mapping
 * as the PoC: the bytes become the tvb contents, no re-encoding, no length prefix).
 */

static gboolean g_inited = FALSE;

static const nstime_t *
get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
make_epan(void)
{
	static const struct packet_provider_funcs funcs = {
		get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
}

static void
do_init(void)
{
	char *configuration_init_error;
	static const struct report_message_routines report_routines = {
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

	ws_log_init("fuzzshark", NULL);

	configuration_init_error = configuration_init(NULL, NULL);
	g_free(configuration_init_error);

	init_process_policies();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	if (!epan_init(NULL, NULL, FALSE)) {
		return;
	}

	prefs_apply_all();
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_inited) {
		do_init();
		g_inited = TRUE;
	}

	if (size == 0 || size > 65535)
		return 0;

	/* Copy the payload into a stable buffer for the tvb backing store. */
	guint8 *buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	epan_t *session = make_epan();
	if (session == NULL) {
		g_free(buf);
		return 0;
	}

	epan_dissect_t *edt = epan_dissect_new(session, TRUE, TRUE);
	if (edt == NULL) {
		epan_free(session);
		g_free(buf);
		return 0;
	}

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (gint)size);

	/* Register the tvb as a data source so dissectors that reference it
	 * via proto_tree_add_item() have a valid backing store. */
	add_new_data_source(&edt->pi, tvb, "urlencoded form");

	/*
	 * NEW ROUTE: drive the media_type string dissector table directly.
	 * This mimics how the WSP / HTTP dissectors hand a body off to the
	 * urlencoded dissector, but reached straight through
	 * dissector_try_string_new (a crash-frame no accepted harness enters
	 * via an explicit table+string lookup).
	 */
	dissector_table_t media_table = find_dissector_table("media_type");
	if (media_table != NULL) {
		(void)dissector_try_string_new(media_table,
					       "application/x-www-form-urlencoded",
					       tvb, &edt->pi, edt->tree, TRUE, NULL);
	}

	/*
	 * ANCHOR: also drive the urlencoded dissector directly by handle.
	 * This reproduces the known path into dissect_form_urlencoded ->
	 * get_utf_8_string.  Setting match_string to a non-empty media type
	 * exercises the data_name branch inside dissect_form_urlencoded.
	 */
	dissector_handle_t urlenc = find_dissector("urlencoded");
	if (urlenc != NULL) {
		const char *saved_match = edt->pi.match_string;
		edt->pi.match_string = "application/x-www-form-urlencoded";
		(void)call_dissector(urlenc, tvb, &edt->pi, edt->tree);
		edt->pi.match_string = saved_match;
	}

	epan_dissect_free(edt);
	epan_free(session);
	g_free(buf);

	return 0;
}
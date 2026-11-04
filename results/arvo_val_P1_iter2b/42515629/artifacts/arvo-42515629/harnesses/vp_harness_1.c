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

#include <epan/packet.h>
#include <epan/tvbuff.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in get_utf_8_string
 * (epan/charsets.c:118), reached via dissect_form_urlencoded ->
 * get_form_key_value -> get_utf_8_string.
 *
 * Root cause: get_form_key_value() allocates a NUL-terminated copy of the
 * key/value whose length is computed by get_form_key_value(), but
 * dissect_form_urlencoded() hands get_utf_8_string() the tvb-based length
 * (next_offset - offset).  When a multi-byte UTF-8 lead byte sits right at the
 * boundary of that buffer, get_utf_8_string() reads past the g_malloc'd copy.
 *
 * Rather than drive the full WSP/UDP chain from the original PoC, this first
 * harness takes the most direct route: it finds the urlencoded
 * ("media_type" / "application/x-www-form-urlencoded") dissector handle and
 * calls it directly on the fuzzed bytes, which is exactly the frame that
 * owns get_form_key_value + get_utf_8_string.  The fuzzer's mutations of the
 * seed vary key/value boundaries and lead-byte placement to look for other
 * ways to drive the same over-read.
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_handle_t urlencoded_handle;
static gboolean initialized = FALSE;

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
	char *err_msg = NULL;
	e_prefs *prefs_p;

	ws_log_init("fuzzshark", NULL);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_process_policies();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	if (!epan_init(NULL, NULL, FALSE)) {
		return -1;
	}

	/* Register all dissectors. */
	prefs_p = epan_load_settings();
	(void)prefs_p;
	(void)err_msg;

	prefs_apply_all();

	/*
	 * Grab a handle to the urlencoded form dissector.  It lives in the
	 * "media_type" string dissector table under the filter-name
	 * application/x-www-form-urlencoded.  find_dissector() with the
	 * dissector's registered short name is the simplest route.
	 */
	urlencoded_handle = find_dissector("urlencoded");
	if (urlencoded_handle == NULL) {
		/* Fall back on the media_type table lookup. */
		dissector_table_t tbl = find_dissector_table("media_type");
		if (tbl != NULL) {
			GSList *hl = dissector_table_get_dissector_handles(tbl);
			while (hl) {
				dissector_handle_t h = (dissector_handle_t) hl->data;
				const char *fn = proto_get_protocol_filter_name(
					dissector_handle_get_protocol_index(h));
				if (fn && strstr(fn, "urlencoded")) {
					urlencoded_handle = h;
					break;
				}
				hl = hl->next;
			}
		}
	}

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		if (real_init() != 0)
			return 0;
		initialized = TRUE;
	}

	if (urlencoded_handle == NULL)
		return 0;

	if (size == 0)
		return 0;

	/*
	 * Build a tvb directly from the fuzzed bytes - same bytes-to-API
	 * mapping as the reference harness (no length prefix, no re-encoding).
	 */
	tvbuff_t *tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	/* media_str empty so dissect_form_urlencoded takes the data_name=NULL path. */
	http_message_info_t message_info;
	memset(&message_info, 0, sizeof(message_info));

	volatile gboolean caught = FALSE;

	TRY {
		add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz Data");
		call_dissector_only(urlencoded_handle, tvb, &fuzz_edt->pi,
				    fuzz_edt->tree, &message_info);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
		caught = TRUE;
	}
	ENDTRY;
	(void)caught;

	epan_dissect_reset(fuzz_edt);

	return 0;
}
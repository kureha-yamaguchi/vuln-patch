#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/packet.h>
#include <epan/tvbuff.h>
#include <epan/proto.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>

#include <wsutil/privileges.h>
#include <wsutil/wslog.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in get_utf_8_string()
 * reached from dissect_form_urlencoded().
 *
 * Root cause: dissect_form_urlencoded() calls get_form_key_value() to
 * malloc a NUL-terminated copy of a key/value run, then passes that copy
 * plus a length (next_offset - offset) to get_utf_8_string(). When the
 * trailing bytes form a multi-byte UTF-8 lead that runs past the end of
 * the allocated buffer, get_utf_8_string() reads past it.
 *
 * We drive the fuzzed bytes straight into the urlencoded dissector,
 * preserving the raw-bytes-to-tvb mapping the reference harness uses, and
 * additionally re-enter the dissector a second time to exercise repeated
 * use through the same call graph (call_dissector_work ->
 * call_dissector_through_handle -> dissect_form_urlencoded ->
 * get_utf_8_string).
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_handle_t urlencoded_handle;

static const nstime_t *
get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
fuzz_epan_new(void)
{
	static const struct packet_provider_funcs funcs = {
		get_frame_ts, NULL, NULL, NULL
	};
	return epan_new(NULL, &funcs);
}

static int
init_once(void)
{
	static int inited = 0;
	if (inited)
		return 1;

	char *err_msg = NULL;

	ws_log_init("fuzzshark", NULL);

	init_process_policies();

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	/* Apply defaults; ignore errors. */
	prefs_apply_all();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	/*
	 * Find the urlencoded dissector. It registers under the media-type
	 * dissector table as "application/x-www-form-urlencoded" and also as
	 * a named dissector "urlencoded".
	 */
	urlencoded_handle = find_dissector("urlencoded");
	if (urlencoded_handle == NULL) {
		GSList *handle_list =
		    dissector_table_get_dissector_handles(find_dissector_table("media_type"));
		while (handle_list) {
			dissector_handle_t h = (dissector_handle_t) handle_list->data;
			const char *fn =
			    proto_get_protocol_filter_name(
			        dissector_handle_get_protocol_index(h));
			if (fn && strstr(fn, "urlencoded") != NULL) {
				urlencoded_handle = h;
				break;
			}
			handle_list = handle_list->next;
		}
	}

	if (urlencoded_handle == NULL) {
		(void)err_msg;
		return 0;
	}

	fuzz_epan = fuzz_epan_new();
	if (fuzz_epan == NULL)
		return 0;

	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	if (fuzz_edt == NULL)
		return 0;

	inited = 1;
	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!init_once())
		return 0;

	if (size == 0 || size > 65535)
		return 0;

	/*
	 * Build a tvb directly from the fuzzed bytes - exactly the
	 * bytes-to-API mapping the reference harness uses (no length prefix,
	 * no re-encoding). The urlencoded dissector walks the whole tvb as
	 * key=value&key=value runs, copies each run with g_malloc and feeds
	 * it to get_utf_8_string with a length derived from the tvb offsets.
	 */
	guint8 *buf = (guint8 *) g_malloc(size);
	memcpy(buf, data, size);

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (gint)size);
	tvb_set_free_cb(tvb, g_free);

	epan_dissect_reset(fuzz_edt);

	volatile int ok = 1;
	TRY {
		add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz urlencoded");

		/*
		 * First pass: match_string empty -> data_name path, but still
		 * walks the key/value runs.  This is the exact call graph the
		 * crash came through:
		 *   call_dissector_* -> call_dissector_work ->
		 *   call_dissector_through_handle -> dissect_form_urlencoded ->
		 *   get_utf_8_string
		 */
		call_dissector_only(urlencoded_handle, tvb,
		                    &fuzz_edt->pi, fuzz_edt->tree, NULL);
	}
	CATCH_ALL {
		ok = 0;
	}
	ENDTRY;

	(void)ok;

	/*
	 * Second re-entrant pass: exercise repeated use of the same parsed
	 * state through the same dissector, which goes down the same
	 * get_utf_8_string path again. Sibling triggers may depend on
	 * residual pinfo/pool state.
	 */
	TRY {
		call_dissector_only(urlencoded_handle, tvb,
		                    &fuzz_edt->pi, fuzz_edt->tree, NULL);
	}
	CATCH_ALL {
		/* ignore */
	}
	ENDTRY;

	return 0;
}
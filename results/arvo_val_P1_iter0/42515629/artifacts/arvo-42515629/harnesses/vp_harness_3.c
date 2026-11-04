#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include <glib.h>

#include <epan/epan.h>
#include <epan/packet.h>
#include <epan/packet_info.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/wmem_scopes.h>
#include <epan/prefs.h>
#include <epan/epan_dissect.h>
#include <epan/timestamp.h>

#include <wsutil/privileges.h>
#include <wsutil/filesystem.h>
#include <wsutil/wslog.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in get_utf_8_string()
 * reached via dissect_form_urlencoded().
 *
 * Root cause: get_utf_8_string() walks a length-counted buffer that was
 * produced by get_form_key_value() (a g_malloc'd, NUL-terminated copy).
 * The "length" passed to get_utf_8_string is the tvb span (next_offset -
 * offset), which can differ from the actual size of the allocated key/value
 * string.  Multi-byte UTF-8 lead bytes at the tail cause reads past the
 * buffer end.
 *
 * We drive the urlencoded dissector directly (via its registered handle in
 * the "media_type" table) so that the fuzzed bytes are fed straight into
 * get_form_key_value()/get_utf_8_string() the same way the PoC did when it
 * arrived through WSP -> http-urlencoded.
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean fuzz_ready = FALSE;
static dissector_handle_t urlencoded_handle;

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
fuzz_init_once(void)
{
	if (fuzz_ready)
		return;

	ws_log_init("fuzzshark", NULL);

	init_process_policies();

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		exit(2);
	}

	/* Prefer the urlencoded dissector, which is the one that calls
	 * get_utf_8_string on get_form_key_value()-allocated buffers. */
	urlencoded_handle = find_dissector("urlencoded");
	if (urlencoded_handle == NULL) {
		/* Fall back to media_type table lookup. */
		dissector_table_t t = find_dissector_table("media_type");
		if (t != NULL) {
			GSList *hl = dissector_table_get_dissector_handles(t);
			while (hl) {
				dissector_handle_t h = (dissector_handle_t)hl->data;
				const char *fn = proto_get_protocol_filter_name(
					dissector_handle_get_protocol_index(h));
				if (fn && strcmp(fn, "urlencoded") == 0) {
					urlencoded_handle = h;
					break;
				}
				hl = hl->next;
			}
		}
	}

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	fuzz_ready = TRUE;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	fuzz_init_once();

	if (urlencoded_handle == NULL)
		return 0;
	if (size == 0)
		return 0;

	/* Copy the fuzz bytes into a managed buffer for the tvb. */
	guint8 *buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	wmem_enter_packet_scope();

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (gint)size);

	packet_info *pinfo = &fuzz_edt->pi;

	/* Reset / set up a minimal pinfo for repeated calls. */
	pinfo->pool = wmem_packet_scope();
	pinfo->layers = wmem_list_new(pinfo->pool);
	pinfo->match_string = NULL;
	pinfo->match_uint = 0;
	pinfo->current_proto = "fuzz-urlencoded";

	tvb_set_free_cb(tvb, g_free);

	/*
	 * Anchor: dissect the fuzzed bytes as application/x-www-form-urlencoded,
	 * which is exactly the path that walked into get_utf_8_string() in the
	 * original crash (just via WSP earlier in the chain).
	 *
	 * Explore: run two sibling entry modes against the same parsed state:
	 *   (1) with match_string unset (data_name == NULL path), and
	 *   (2) with match_string set (the (%s) col append / proto_item path).
	 */
	volatile int ok = 1;
	TRY {
		add_new_data_source(pinfo, tvb, "Fuzz urlencoded");
		call_dissector_only(urlencoded_handle, tvb, pinfo, fuzz_edt->tree, NULL);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
		ok = 0;
	}
	ENDTRY;

	/* Sibling path: set match_string so dissect_form_urlencoded takes the
	 * data_name-driven branch, re-running get_utf_8_string on the same key/
	 * value spans. */
	if (ok) {
		pinfo->match_string = "application/x-www-form-urlencoded";
		TRY {
			call_dissector_only(urlencoded_handle, tvb, pinfo, fuzz_edt->tree, NULL);
		}
		CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
		}
		ENDTRY;
	}

	wmem_leave_packet_scope();

	return 0;
}
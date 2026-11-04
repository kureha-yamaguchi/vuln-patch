#include <config.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <stdint.h>
#include <stddef.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/packet.h>
#include <epan/tvbuff.h>
#include <epan/proto.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/exceptions.h>

#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/wslog.h>

#include <wiretap/wtap.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in get_utf_8_string()
 * reached via dissect_form_urlencoded().
 *
 * Root cause: dissect_form_urlencoded() hands get_utf_8_string() a pointer
 * from get_form_key_value() together with a length (next_offset - offset).
 * get_utf_8_string() reads up to `length` bytes starting at ptr; when a
 * trailing multi-byte UTF-8 lead byte makes it advance `ptr` past the end
 * of the buffer that was sized by the key/value extraction, it over-reads.
 *
 * This harness drives the fuzz bytes straight into the urlencoded dissector
 * (and, for exploration, through the media_type string table and directly
 * into the handle found via find_dissector), preserving the raw byte->tvb
 * mapping so the recorded PoC remains a valid seed.
 */

static epan_t        *fuzz_epan;
static epan_dissect_t *fuzz_edt;

static const nstime_t *
fuzz_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
fuzz_epan_new(void)
{
	static const struct packet_provider_funcs funcs = {
		fuzz_get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
}

static int
fuzz_init(void)
{
	char *configuration_init_error;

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
		return 0;
	}

	/* Apply a default set of preferences. */
	prefs_apply_all();

	fuzz_epan = fuzz_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

static dissector_handle_t urlencoded_handle;
static int initialized;

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	tvbuff_t *tvb;
	packet_info *pinfo;

	if (!initialized) {
		if (!fuzz_init())
			return 0;
		urlencoded_handle = find_dissector("urlencoded");
		initialized = 1;
	}

	if (urlencoded_handle == NULL)
		return 0;

	if (size == 0)
		return 0;

	/* Reset per-packet dissection state. */
	epan_dissect_reset(fuzz_edt);

	pinfo = &fuzz_edt->pi;

	/*
	 * Build a tvb holding the raw fuzz bytes, exactly as given.
	 * This is the same byte->buffer mapping the reference target uses:
	 * no length prefix, no re-encoding.
	 */
	tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	/* epan_dissect_reset recreates the layer list; make sure one exists. */
	if (pinfo->layers == NULL)
		pinfo->layers = wmem_list_new(pinfo->pool);

	add_new_data_source(pinfo, tvb, "Fuzz Data");

	/*
	 * Drive the urlencoded dissector directly. This reaches
	 * dissect_form_urlencoded() -> get_utf_8_string() through the
	 * real call_dissector()/call_dissector_work() path, which is
	 * the crash region, but by a different entry point than the WSP
	 * route the original PoC used.
	 */
	TRY {
		call_dissector(urlencoded_handle, tvb, pinfo, fuzz_edt->tree);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
		/* swallow normal dissector exceptions */
	}
	ENDTRY;

	/*
	 * Exploration: also feed the same bytes through the media_type
	 * string dissector table with a urlencoded match string. This
	 * exercises dissector_try_string_new() -> call_dissector_work()
	 * -> dissect_form_urlencoded(), a sibling call path into the same
	 * root cause.
	 */
	{
		dissector_table_t media_table = find_dissector_table("media_type");
		if (media_table != NULL) {
			TRY {
				dissector_try_string(media_table,
						     "application/x-www-form-urlencoded",
						     tvb, pinfo, fuzz_edt->tree, NULL);
			}
			CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
			}
			ENDTRY;
		}
	}

	return 0;
}
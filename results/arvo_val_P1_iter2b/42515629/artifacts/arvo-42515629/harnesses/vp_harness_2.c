#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/packet.h>
#include <epan/epan_dissect.h>
#include <epan/tvbuff.h>
#include <epan/proto.h>
#include <wsutil/privileges.h>
#include <wsutil/filesystem.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in get_utf_8_string()
 * reached via dissect_form_urlencoded().
 *
 * Root cause: get_utf_8_string() walks a buffer of `length` bytes but the
 * length handed to it (next_offset - offset in dissect_form_urlencoded) may
 * not match the actually-allocated / NUL-terminated key/value buffer, so a
 * multi-byte UTF-8 lead near the end reads past the end.
 *
 * This harness drives the urlencoded dissector directly with the fuzzed
 * bytes as the tvb payload, which is the most direct route into the faulting
 * frame. It uses only the public dissector/epan API.
 */

static gboolean g_initialized = FALSE;
static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_handle_t urlencoded_handle;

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
	if (g_initialized)
		return 0;

	if (!epan_init(NULL, NULL, FALSE)) {
		return -1;
	}

	/* Find the urlencoded dissector handle. It is registered by name. */
	urlencoded_handle = find_dissector("urlencoded");
	if (urlencoded_handle == NULL) {
		/* Fall back: try the media-type registration key. */
		urlencoded_handle = find_dissector("application/x-www-form-urlencoded");
	}

	fuzz_epan = fuzz_epan_new();
	if (fuzz_epan == NULL)
		return -1;

	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	if (fuzz_edt == NULL)
		return -1;

	g_initialized = TRUE;
	return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (fuzz_init() != 0)
		return 0;

	if (urlencoded_handle == NULL)
		return 0;

	if (size == 0 || size > 65535)
		return 0;

	/* Copy fuzz bytes into a persistent buffer that survives the tvb. */
	guint8 *buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (gint)size);

	epan_dissect_reset(fuzz_edt);

	TRY {
		/* Attach as a real data source so offsets are valid. */
		add_new_data_source(&fuzz_edt->pi, tvb, "Form URL Encoded");

		/* Drive the urlencoded dissector directly into the faulting
		 * frame. No match_string / data: dissect_form_urlencoded will
		 * still parse key/value pairs and call get_utf_8_string(). */
		call_dissector_only(urlencoded_handle, tvb, &fuzz_edt->pi,
				    fuzz_edt->tree, NULL);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
		/* Dissector threw a recoverable exception; not our bug. */
	}
	ENDTRY;

	tvb_free(tvb);
	g_free(buf);

	return 0;
}
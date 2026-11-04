#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/packet.h>
#include <epan/charsets.h>
#include <epan/wmem_scopes.h>
#include <epan/tvbuff.h>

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
#include <epan/epan_dissect.h>
#include <epan/disabled_protos.h>

static int g_initialized = 0;
static epan_t *g_epan;
static epan_dissect_t *g_edt;
static dissector_handle_t g_urlencoded_handle;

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

static void
fuzz_init_once(void)
{
	if (g_initialized)
		return;
	g_initialized = 1;

	ws_log_init("fuzzshark", NULL);

	/* We don't need wiretap plugins or external profiles; just init epan. */
	if (!epan_init(NULL, NULL, FALSE)) {
		/* If init fails, leave handles NULL; harness will no-op. */
		return;
	}

	epan_load_settings();

	g_epan = fuzz_epan_new();
	g_edt = epan_dissect_new(g_epan, TRUE, TRUE);

	/* Public lookup of the dissector by name. */
	g_urlencoded_handle = find_dissector("urlencoded");
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	fuzz_init_once();

	if (size == 0)
		return 0;

	/*
	 * ANCHOR: drive get_utf_8_string directly with the fuzzed bytes.
	 * This is exactly the operation dissect_form_urlencoded performs on
	 * the g_malloc'd key/value buffer (the allocation that sized the
	 * overflowed memory).  The PoC bytes map straight into (ptr, length).
	 *
	 * NB: in the vulnerable dissector the 'length' passed is derived from
	 * tvb offsets, not from the NUL-terminated string length, so we
	 * deliberately pass the raw size as length over the raw buffer.
	 */
	{
		guint8 *decoded;

		decoded = get_utf_8_string(NULL, (const guint8 *)data, (gint)size);
		if (decoded)
			wmem_free(NULL, decoded);

		/* Metamorphic-ish: idempotence - decoding already-valid UTF-8
		 * output over its own strlen should not crash either. */
		{
			guint8 *d2 = get_utf_8_string(NULL, (const guint8 *)data, (gint)size);
			if (d2) {
				size_t l2 = strlen((const char *)d2);
				guint8 *d3 = get_utf_8_string(NULL, d2, (gint)l2);
				if (d3)
					wmem_free(NULL, d3);
				wmem_free(NULL, d2);
			}
		}
	}

	/*
	 * EXPLORE: drive the same bytes through the real dissector path that
	 * crashed, reaching get_utf_8_string via dissect_form_urlencoded.
	 * We build a tvb and call the urlencoded dissector handle directly.
	 */
	if (g_urlencoded_handle != NULL && g_edt != NULL) {
		tvbuff_t *tvb;

		epan_dissect_reset(g_edt);

		tvb = tvb_new_real_data(data, (guint)size, (gint)size);
		if (tvb != NULL) {
			/* call_dissector_only tolerates rejection and does not
			 * fall back to the data dissector, keeping us on the
			 * urlencoded path. */
			call_dissector_only(g_urlencoded_handle, tvb,
					    &g_edt->pi, g_edt->tree, NULL);

			tvb_free(tvb);
		}
	}

	return 0;
}
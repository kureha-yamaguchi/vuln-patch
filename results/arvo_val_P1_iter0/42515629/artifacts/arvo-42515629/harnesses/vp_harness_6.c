#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/packet.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/exceptions.h>
#include <epan/epan_dissect.h>
#include <epan/wmem_scopes.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>

/* get_utf_8_string is internal; reach the same code path via the public
 * tvb_get_string_enc() with ENC_UTF_8, and via the urlencoded dissector. */

static gboolean g_initialized = FALSE;
static epan_t *g_epan;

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
ensure_init(void)
{
	if (g_initialized)
		return;
	g_initialized = TRUE;

	/* init_progfile_dir is declared in wsutil/filesystem.h; call through
	 * the public API. Use the OSS-Fuzz safe init sequence. */
	init_process_policies();

	char *err = NULL;
	if (!epan_init(NULL, NULL, FALSE)) {
		/* even if it fails, continue best-effort */
	}
	(void)err;

	g_epan = make_epan();
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ensure_init();

	if (size == 0)
		return 0;

	/* Copy the fuzzed bytes into a buffer owned by us for the tvb. */
	guint8 *buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	/* Build a real-backed tvb (no capture file needed). */
	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (gint)size);

	volatile gboolean caught = FALSE;

	/*
	 * SIBLING PROBE 1:
	 * Directly exercise the UTF-8 decoding code (get_utf_8_string) through
	 * the public tvb_get_string_enc() with ENC_UTF_8. The crash root cause
	 * is that get_utf_8_string reads past the end of its source buffer when
	 * a multibyte lead byte near the end claims more continuation bytes than
	 * remain. Vary offset and length to drive many boundary conditions.
	 */
	TRY {
		guint max = tvb_captured_length(tvb);
		/* Try decoding at several offsets and lengths derived from input. */
		guint o;
		for (o = 0; o < max; o++) {
			gint len = (gint)(max - o);
			char *s = (char *)tvb_get_string_enc(NULL, tvb, (gint)o, len, ENC_UTF_8);
			if (s)
				wmem_free(NULL, s);
		}
		/* Also try the whole buffer in one shot. */
		if (max > 0) {
			char *s = (char *)tvb_get_string_enc(NULL, tvb, 0, (gint)max, ENC_UTF_8);
			if (s)
				wmem_free(NULL, s);
		}
	}
	CATCH_ALL {
		caught = TRUE;
	}
	ENDTRY;

	/*
	 * SIBLING PROBE 2:
	 * Drive the same decoder through the urlencoded dissector path
	 * (dissect_form_urlencoded -> get_form_key_value -> get_utf_8_string),
	 * which is the exact faulting call chain from the report. We reach it
	 * through the public media_type dissector table, matching how the PoC
	 * flowed in. The fuzzed bytes are passed verbatim as the tvb payload.
	 */
	{
		dissector_handle_t h = find_dissector("urlencoded");
		if (h != NULL) {
			epan_dissect_t *edt = epan_dissect_new(g_epan, TRUE, TRUE);
			if (edt != NULL) {
				TRY {
					/* Provide a media_str so dissect_form_urlencoded has a data_name. */
					http_message_info_t mi;
					memset(&mi, 0, sizeof(mi));
					mi.media_str = "application/x-www-form-urlencoded";

					call_dissector_only(h, tvb, &edt->pi, edt->tree, &mi);
				}
				CATCH_ALL {
					caught = TRUE;
				}
				ENDTRY;
				epan_dissect_free(edt);
			}
		}
	}

	(void)caught;

	tvb_free(tvb);
	g_free(buf);

	return 0;
}
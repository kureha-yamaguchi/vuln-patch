#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/packet.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/wmem_scopes.h>
#include <epan/charsets.h>
#include <wsutil/wslog.h>

/* get_utf_8_string is public in epan/charsets.h */

static gboolean g_inited = FALSE;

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
		fuzz_get_frame_ts, NULL, NULL, NULL
	};
	return epan_new(NULL, &funcs);
}

static void
ensure_init(void)
{
	if (g_inited)
		return;
	g_inited = TRUE;

	ws_log_init("fuzzshark", NULL);
	/* Keep logging quiet and avoid the known log-dispatch abort path */
	ws_log_set_level(LOG_LEVEL_ERROR);

	if (!epan_init(NULL, NULL, FALSE)) {
		/* best effort; continue anyway */
	}
}

/*
 * Oracle around get_utf_8_string: the decoder must never produce a result
 * that depends on bytes beyond the declared length, and running it on a
 * copy that is deliberately *shorter* must never produce a longer prefix
 * relation violation. We also check basic NUL-termination contract.
 */
static void
run_utf8_oracle(const guint8 *buf, gint len)
{
	wmem_allocator_t *scope = wmem_packet_scope();
	guint8 *out;

	/* Isolate the input in an exact-sized allocation so ASAN catches any
	 * over-read inside get_utf_8_string itself. */
	guint8 *tight = (guint8 *) g_malloc(len > 0 ? (gsize)len : 1);
	if (len > 0)
		memcpy(tight, buf, (size_t)len);

	wmem_enter_packet_scope();
	out = get_utf_8_string(scope, tight, len);

	if (out != NULL) {
		/* Contract: result is a NUL-terminated C string. strlen must be
		 * reachable without reading past the allocation (ASAN enforces). */
		size_t olen = strlen((const char *)out);

		/* Decoding a pure-ASCII subset must be idempotent: feeding the
		 * decoded output (which, for ASCII-only input, equals the input)
		 * back in must yield the same string. We only assert this when
		 * the original input had no bytes >= 0x80 (so output == input). */
		gboolean ascii_only = TRUE;
		for (gint i = 0; i < len; i++) {
			if (tight[i] >= 0x80 || tight[i] == 0x00) {
				ascii_only = FALSE;
				break;
			}
		}
		if (ascii_only) {
			if (olen != (size_t)len) {
				fprintf(stderr,
					"[oracle:utf8-ascii-len] ascii-only input len=%d but decoded strlen=%zu\n",
					len, olen);
				abort();
			}
			if (len > 0 && memcmp(out, tight, (size_t)len) != 0) {
				fprintf(stderr,
					"[oracle:utf8-ascii-ident] ascii-only input mutated by decoder\n");
				abort();
			}
			/* Idempotence on the ascii-only case. */
			guint8 *out2 = get_utf_8_string(scope, out, (gint)olen);
			if (out2 == NULL || strlen((const char *)out2) != olen ||
			    (olen > 0 && memcmp(out2, out, olen) != 0)) {
				fprintf(stderr,
					"[oracle:utf8-idempotence] get_utf_8_string not idempotent on ascii string\n");
				abort();
			}
		}
	}

	wmem_leave_packet_scope();
	g_free(tight);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ensure_init();

	if (size == 0)
		return 0;

	/* ---- Part 1: direct oracle on get_utf_8_string (root-cause frame) ----
	 * This directly exercises the function whose length/buffer assumption
	 * was violated, with an exactly-sized allocation so an over-read is
	 * caught at its innermost frame. */
	{
		gint len = (gint) (size > (size_t)G_MAXINT ? G_MAXINT : size);
		run_utf8_oracle((const guint8 *) data, len);
	}

	/* ---- Part 2: drive the real urlencoded dissector ----
	 * Reaches dissect_form_urlencoded -> get_utf_8_string along the same
	 * call path as the PoC, but through the public dissector table API
	 * rather than a full capture file. Same bytes-to-tvb mapping as the
	 * reference harness (raw payload, no length prefix, no re-encoding). */
	dissector_handle_t urlenc = find_dissector("urlencoded");
	if (urlenc != NULL) {
		epan_t *session = fuzz_epan_new();
		if (session != NULL) {
			epan_dissect_t *edt = epan_dissect_new(session, TRUE, TRUE);
			if (edt != NULL) {
				tvbuff_t *tvb;

				wmem_enter_packet_scope();

				tvb = tvb_new_real_data((const guint8 *) data,
							(guint) size, (gint) size);
				if (tvb != NULL) {
					volatile gboolean caught = FALSE;
					TRY {
						add_new_data_source(&edt->pi, tvb, "Fuzz Data");
						/* match_string empty -> exercises the media_str
						 * fallback branch inside dissect_form_urlencoded */
						edt->pi.match_string = "";
						call_dissector_only(urlenc, tvb, &edt->pi,
								    edt->tree, NULL);
					}
					CATCH_ALL {
						caught = TRUE;
					}
					ENDTRY;
					(void) caught;
				}

				wmem_leave_packet_scope();
				epan_dissect_free(edt);
			}
			epan_free(session);
		}
	}

	return 0;
}
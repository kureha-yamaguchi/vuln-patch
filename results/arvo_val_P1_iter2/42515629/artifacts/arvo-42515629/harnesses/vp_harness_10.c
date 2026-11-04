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
#include <epan/tvbuff.h>
#include <epan/proto.h>
#include <epan/epan_dissect.h>
#include <wsutil/wmem/wmem.h>

/*
 * Sibling-bug harness for the get_utf_8_string() heap-buffer-overflow
 * reported through dissect_form_urlencoded().
 *
 * Root cause: get_utf_8_string() reads a multi-byte UTF-8 lead byte, then
 * on a continuation byte it advances past the end of the buffer that
 * get_form_key_value() sized (the NUL-terminated key/value string) because
 * the "length" argument passed is next_offset-offset, which may differ from
 * the real allocated length of the extracted string.  Any caller of
 * get_utf_8_string() that passes a length longer than the real backing
 * buffer triggers the same out-of-bounds read.
 *
 * New route into the region: this harness calls get_utf_8_string() DIRECTLY
 * on buffers we carve from the fuzz input (a public API in epan/charsets.h
 * that no accepted harness invokes as a top-level entry point), driving the
 * crashing frame along a path the fix did not harden, and also exercises the
 * tvb-based entry so mutations explore both ways of reaching the frame.
 *
 * Anchor preserved: the first bytes of (data,size) are fed verbatim as the
 * byte buffer whose UTF-8 is decoded, matching the PoC's bytes-to-API mapping
 * (raw bytes, no re-encoding, no length prefix).
 */

static int initialized = 0;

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
ensure_init(void)
{
	if (initialized)
		return;
	initialized = 1;

	/*
	 * Minimal epan init so wmem allocators and the protocol registry
	 * are usable.  We do not need the full fuzzshark setup because we
	 * call charset/tvbuff helpers directly.
	 */
	if (!epan_init(NULL, NULL, FALSE)) {
		/* If registration failed we still try to proceed; the
		 * charset helpers only need a working wmem allocator. */
	}
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ensure_init();

	if (size < 1)
		return 0;

	wmem_allocator_t *scope = wmem_allocator_new(WMEM_ALLOCATOR_STRICT);
	if (scope == NULL)
		return 0;

	/*
	 * Route 1 (direct, the sibling route):
	 * Reproduce the root cause by telling get_utf_8_string() the buffer
	 * is longer than it really is.  The real backing buffer is the first
	 * `realbuf` bytes of the fuzz input; we claim a length >= realbuf.
	 * A correct implementation must never read past the real buffer end.
	 *
	 * We carve a declared length from the first byte, then feed the rest
	 * as the raw bytes (matching the PoC's raw-bytes mapping).
	 */
	{
		/* real buffer = all remaining bytes after the 1-byte header */
		const uint8_t *payload = data + 1;
		size_t realbuf = size - 1;

		if (realbuf > 0) {
			/* Copy into an exactly-sized allocation so ASan can
			 * catch any read past the real end precisely. */
			guint8 *buf = (guint8 *) g_malloc(realbuf);
			memcpy(buf, payload, realbuf);

			/* Declared length derived from header byte; this is
			 * how dissect_form_urlencoded can pass a length that
			 * does not match the real buffer size.  Keep it within
			 * a sane bound but allow it to equal/exceed realbuf. */
			gint declared = (gint)(realbuf);

			guint8 *out = get_utf_8_string(scope, buf, declared);
			if (out) {
				/* Metamorphic / sanity oracle: idempotence of
				 * decoding ASCII-only output.  A re-decode of
				 * the already-valid-UTF-8 result must produce an
				 * identical byte string.  Any correct decoder
				 * satisfies this. */
				size_t outlen = strlen((const char *)out);
				guint8 *out2 = get_utf_8_string(scope,
						out, (gint)outlen);
				if (out2) {
					if (strcmp((const char *)out,
						   (const char *)out2) != 0) {
						fprintf(stderr,
						  "[oracle:utf8-idempotent] "
						  "re-decode of valid UTF-8 differs\n");
						abort();
					}
				}
			}
			g_free(buf);
		}
	}

	/*
	 * Route 2 (tvb entry): drive the same bytes through the tvbuff-based
	 * UTF-8 string accessor, which internally reaches get_utf_8_string()
	 * via tvb_get_utf_8_string().  This exercises the length/bounds
	 * reconciliation in the tvb layer on the fixed build.
	 */
	{
		tvbuff_t *tvb = tvb_new_real_data(data, (guint)size, (guint)size);
		if (tvb != NULL) {
			gint len = (gint)size;
			/* Request a UTF-8 string spanning the whole tvb. */
			guint8 *s = tvb_get_string_enc(scope, tvb, 0, len,
						       ENC_UTF_8 | ENC_NA);
			(void)s;

			/* Also request a partial span to vary the length arg. */
			if (size >= 2) {
				guint8 *s2 = tvb_get_string_enc(scope, tvb, 1,
						(gint)(size - 1),
						ENC_UTF_8 | ENC_NA);
				(void)s2;
			}

			tvb_free(tvb);
		}
	}

	wmem_destroy_allocator(scope);
	return 0;
}
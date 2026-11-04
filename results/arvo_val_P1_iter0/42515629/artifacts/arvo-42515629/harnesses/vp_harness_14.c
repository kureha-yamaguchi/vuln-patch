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
#include <epan/wmem_scopes.h>
#include <epan/charsets.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>

#include <wsutil/wslog.h>

/*
 * Sibling-bug harness for the get_utf_8_string() heap-buffer-overflow.
 *
 * Root cause: get_utf_8_string() reads a multi-byte UTF-8 lead byte and then
 * dereferences following bytes (*ptr) relying on the caller-supplied `length`
 * to bound the buffer. When the buffer produced by get_form_key_value() (a
 * g_malloc'd NUL-terminated C string) is shorter than the `length` passed in
 * (next_offset - offset computed on the tvb, which may differ from the actual
 * allocated string length), the inner loop walks off the end of the heap
 * allocation.
 *
 * This harness drives the SAME underlying primitive directly: it calls
 * get_utf_8_string() with a scope allocator, a heap buffer whose real size is
 * carved from the fuzz input, and a `length` argument that may exceed that
 * buffer -- exactly the mismatch dissect_form_urlencoded relies on not
 * happening. It also adds a metamorphic oracle: for a length that is within the
 * real buffer bounds and NUL-free, ASCII-only content must round-trip byte for
 * byte through get_utf_8_string (no replacement characters, same length).
 *
 * The PoC bytes map straight into the raw buffer handed to get_utf_8_string,
 * preserving the bytes-to-API relationship of the urlencoded path (the PoC
 * content ends up as the key/value bytes that reach get_utf_8_string).
 */

static int g_inited = 0;

static const nstime_t *
fuzz_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static void
ensure_init(void)
{
	if (g_inited)
		return;
	g_inited = 1;

	ws_log_init("fuzzshark", NULL);

	static const struct packet_provider_funcs funcs = {
		fuzz_get_frame_ts, NULL, NULL, NULL
	};

	/* Minimal epan init so wmem scopes etc. are usable. */
	if (!epan_init(NULL, NULL, FALSE)) {
		/* even if this fails we can still exercise wmem allocators */
	}

	(void)funcs;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ensure_init();

	if (size < 1)
		return 0;

	/*
	 * Carve a "claimed length" from the first byte, then treat the rest
	 * as the raw buffer. This mimics dissect_form_urlencoded passing
	 * (next_offset - offset) as length while the buffer itself came from
	 * get_form_key_value and may be a different size.
	 */
	guint8 len_bias = data[0];
	const uint8_t *payload = data + 1;
	size_t payload_len = size - 1;

	/* Allocate the raw buffer at exactly payload_len bytes (no slack),
	 * so any over-read is caught by ASan. Mirror get_form_key_value's
	 * g_malloc + NUL-termination idiom but keep the payload NUL-less-ish
	 * by copying verbatim. */
	guint8 *buf = (guint8 *)g_malloc(payload_len == 0 ? 1 : payload_len);
	if (payload_len > 0)
		memcpy(buf, payload, payload_len);

	/* The length argument the vulnerable caller trusts. Deliberately
	 * allow it to exceed payload_len (the sibling condition). */
	gint claimed_len = (gint)payload_len + (gint)(len_bias & 0x0f) - 7;
	if (claimed_len < 0)
		claimed_len = 0;

	wmem_allocator_t *scope = wmem_allocator_new(WMEM_ALLOCATOR_SIMPLE);

	/* Primary call: this is the exact primitive that overflowed. */
	guint8 *decoded = get_utf_8_string(scope, buf, claimed_len);

	/*
	 * Metamorphic oracle: when the claimed length is within the real
	 * buffer and the content is pure ASCII (every byte < 0x80, none NUL),
	 * get_utf_8_string must reproduce the input byte-for-byte: no
	 * substitution, identical length. Any divergence means the decoder
	 * mishandled a well-formed single-byte sequence.
	 */
	if (claimed_len >= 0 && (size_t)claimed_len <= payload_len) {
		int ascii_clean = 1;
		for (gint i = 0; i < claimed_len; i++) {
			if (buf[i] >= 0x80 || buf[i] == 0x00) {
				ascii_clean = 0;
				break;
			}
		}
		if (ascii_clean && decoded != NULL) {
			size_t dl = strlen((const char *)decoded);
			if (dl != (size_t)claimed_len) {
				fprintf(stderr,
				    "[oracle:ascii-roundtrip] length mismatch: "
				    "in=%d out=%zu\n", claimed_len, dl);
				abort();
			}
			if (claimed_len > 0 &&
			    memcmp(decoded, buf, (size_t)claimed_len) != 0) {
				fprintf(stderr,
				    "[oracle:ascii-roundtrip] content mismatch "
				    "for pure-ASCII input\n");
				abort();
			}
		}
	}

	/* Second call exercising a length larger than the buffer explicitly,
	 * re-entering the same code path with the known-bad relation. */
	if (payload_len > 0) {
		gint over = (gint)payload_len + 3;
		(void)get_utf_8_string(scope, buf, over);
	}

	wmem_destroy_allocator(scope);
	g_free(buf);

	return 0;
}
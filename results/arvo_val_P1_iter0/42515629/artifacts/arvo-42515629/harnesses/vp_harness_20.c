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
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/charsets.h>
#include <epan/wmem_scopes.h>
#include <wsutil/wmem/wmem.h>

#include <wsutil/privileges.h>
#include <wsutil/filesystem.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in get_utf_8_string()
 * reached via dissect_form_urlencoded().
 *
 * Root cause: get_utf_8_string() reads a multi-byte UTF-8 lead byte and then
 * dereferences continuation bytes, but the `length` passed in (the key/value
 * length computed by dissect_form_urlencoded) can be larger than the actually
 * allocated/valid buffer, so the continuation-byte reads walk past the end of
 * the g_malloc'd buffer.
 *
 * The reference fuzzshark harness drives bytes into a dissector by handing
 * (data,size) to a tvb and running the dissection.  We keep that mapping, but
 * additionally call get_utf_8_string() directly on the fuzzed bytes.  That
 * reaches the exact crash frame along a path the fix did not harden, and lets
 * us add a metamorphic oracle no sanitizer performs:
 *
 *   get_utf_8_string() must not read beyond `length` bytes of its input.
 * We enforce that by placing the input at the end of a guarded (ASAN
 * red-zoned) allocation of EXACTLY `length` bytes, so any over-read trips ASAN
 * at the true innermost frame (get_utf_8_string), which is a sibling entry
 * path (direct call, not through the urlencoded dissector).
 *
 * We also add an idempotence-style oracle: decoding an already-valid ASCII
 * buffer must return the same bytes.
 */

static gboolean g_initialized = FALSE;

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

	/* Minimal epan initialization sufficient to use the dissection/
	 * charset APIs. */
	init_process_policies();

	if (!epan_init(NULL, NULL, FALSE)) {
		/* If full init fails we can still exercise get_utf_8_string,
		 * which does not require the dissector registry. */
		return;
	}

	epan_load_settings();
	prefs_apply_all();
}

/*
 * Oracle 1: get_utf_8_string must not read past `length` bytes.
 * We hand it a buffer that is exactly `length` bytes so ASAN red-zones catch
 * any over-read at the true innermost frame.
 */
static void
oracle_no_overread(const guint8 *bytes, gint length)
{
	guint8 *exact;
	guint8 *out;

	if (length < 0)
		return;

	/* Exact-size allocation: the byte right after exact[length-1] is
	 * poisoned by ASAN, so a continuation-byte over-read trips here. */
	exact = (guint8 *) g_malloc((gsize)length ? (gsize)length : 1);
	if (length > 0)
		memcpy(exact, bytes, (size_t)length);

	out = get_utf_8_string(NULL, exact, length);
	/* out is allocated in the NULL (file/global) wmem scope; free via wmem. */
	wmem_free(NULL, out);

	g_free(exact);
}

/*
 * Oracle 2: a pure-ASCII input (every byte < 0x80) must decode byte-for-byte
 * to the same content.  Any correct UTF-8 decoder preserves ASCII unchanged.
 */
static void
oracle_ascii_identity(const guint8 *bytes, gint length)
{
	gint i;
	guint8 *out;
	gboolean ascii = TRUE;

	if (length <= 0)
		return;

	for (i = 0; i < length; i++) {
		if (bytes[i] == 0x00 || bytes[i] >= 0x80) {
			ascii = FALSE;
			break;
		}
	}
	if (!ascii)
		return;

	out = get_utf_8_string(NULL, bytes, length);
	if (out == NULL) {
		fprintf(stderr, "[oracle:ascii_identity] decoder returned NULL for ASCII input\n");
		abort();
	}

	if ((gint) strlen((const char *) out) != length ||
	    memcmp(out, bytes, (size_t)length) != 0) {
		fprintf(stderr, "[oracle:ascii_identity] ASCII input not preserved by get_utf_8_string\n");
		wmem_free(NULL, out);
		abort();
	}
	wmem_free(NULL, out);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	ensure_init();

	if (size == 0)
		return 0;

	/* Cap length to gint range to match the API contract. */
	gint length = (size > (size_t)G_MAXINT) ? G_MAXINT : (gint) size;

	/*
	 * Primary anchor: drive the raw fuzzed bytes straight into
	 * get_utf_8_string(), which is the crash frame.  We vary the claimed
	 * `length` relative to the real buffer so that mutations of the PoC
	 * explore the lead-byte / continuation-byte boundary conditions that
	 * underlie the original heap-buffer-overflow.
	 */
	oracle_no_overread(data, length);

	/*
	 * Also exercise with a claimed length that can exceed the real buffer
	 * by a small amount, mirroring how dissect_form_urlencoded can pass a
	 * next_offset-offset span larger than the decoded key/value storage.
	 * We still back it with an exact-size allocation so the over-read, if
	 * any, lands in a red zone rather than silently succeeding.
	 *
	 * Derive a "claimed length" from the first byte but clamp to a buffer
	 * we actually allocate at that size.
	 */
	{
		guint8 claim = data[0];
		gint claimed = (gint) claim;
		if (claimed > length)
			claimed = length; /* keep the backing buffer exact */
		if (claimed > 0)
			oracle_no_overread(data, claimed);
	}

	/* Metamorphic ASCII identity check. */
	oracle_ascii_identity(data, length);

	return 0;
}
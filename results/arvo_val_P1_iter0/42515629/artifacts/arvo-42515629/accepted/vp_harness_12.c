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
#include <epan/charsets.h>
#include <epan/wmem_scopes.h>
#include <wsutil/wmem/wmem.h>

#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>
#include <ui/failure_message.h>

#include <epan/timestamp.h>
#include <epan/prefs.h>
#include <epan/epan_dissect.h>

/*
 * Sibling-bug harness for the heap-buffer-overflow in get_utf_8_string()
 * (epan/charsets.c:118), reached via dissect_form_urlencoded ->
 * get_utf_8_string.  The root cause: get_utf_8_string() walks a buffer of
 * 'length' bytes but, for multi-byte UTF-8 lead bytes, dereferences the
 * continuation byte *ptr before confirming the buffer actually contains it
 * relative to the declared 'length'.  The buffer handed in by
 * get_form_key_value() is a NUL-terminated string whose malloc'd size is the
 * number of bytes copied, but 'length' is computed from tvb offsets which can
 * be larger than the copied string (or the final byte can be a truncated
 * lead byte), so get_utf_8_string reads past the allocation.
 *
 * Rather than stand up a full epan_dissect run (which requires a wtap record
 * and frame data that the PoC bytes don't easily describe), we drive the
 * exact crashing leaf, get_utf_8_string(), directly with the fuzzed bytes,
 * using the same bytes->buffer mapping the urlencoded dissector uses: a
 * g_malloc'd buffer sized to the copied content, a length argument derived
 * from the input, and a scope allocator.  This exercises the under-fuzzed
 * leaf along a path no existing target covers.
 *
 * We also add a metamorphic / invariant oracle: get_utf_8_string must never
 * read beyond [ptr, ptr+length).  We detect over-reads by placing the input
 * at the very end of a page-guarded (ASAN-poisoned) allocation whose size is
 * exactly 'length' bytes, so any read of ptr[length] or beyond is caught by
 * ASAN as a heap-buffer-overflow -- the same signal as the original crash,
 * but reached through the leaf directly.  Additionally we assert the
 * well-formedness relation: the decoded string length must be >= number of
 * ASCII bytes in the input (every <0x80 byte contributes exactly one byte),
 * which any correct implementation satisfies.
 */

static gboolean g_epan_ok = FALSE;

static const nstime_t *
fuzz_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static void
init_epan_once(void)
{
	static const struct report_message_routines fuzz_report_routines = {
		failure_message,
		failure_message,
		open_failure_message,
		read_failure_message,
		write_failure_message,
		cfile_open_failure_message,
		cfile_dump_open_failure_message,
		cfile_read_failure_message,
		cfile_write_failure_message,
		cfile_close_failure_message
	};
	static const struct packet_provider_funcs funcs = {
		fuzz_get_frame_ts, NULL, NULL, NULL
	};

	if (g_epan_ok)
		return;

	ws_log_init("fuzzshark", NULL);

	if (!configuration_init(NULL, NULL)) {
		/* best effort */
	}

	init_process_policies();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	if (!epan_init(NULL, NULL, FALSE)) {
		g_epan_ok = FALSE;
		return;
	}

	/* Create/destroy a session to prime provider funcs usage path. */
	epan_t *e = epan_new(NULL, &funcs);
	if (e)
		epan_free(e);

	g_epan_ok = TRUE;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	init_epan_once();
	if (!g_epan_ok)
		return 0;

	if (size == 0)
		return 0;

	/*
	 * Mirror dissect_form_urlencoded / get_form_key_value's mapping:
	 * get_form_key_value() g_malloc's a buffer and copies the key/value
	 * bytes into it, then get_utf_8_string() is called with a 'length'
	 * taken from tvb offsets.  The bug is that 'length' can exceed the
	 * actual copied content.  We reproduce that mismatch opportunity by
	 * carving a payload and a (possibly over-long) length from the input.
	 *
	 * Byte layout:
	 *   data[0]      : length-skew selector (adds extra declared length)
	 *   data[1..]    : the raw bytes to decode (the "value")
	 *
	 * We allocate the content buffer to EXACTLY the number of content
	 * bytes so ASAN flags any read past the end -- the same over-read the
	 * original crash exhibited.  The declared 'length' may be larger than
	 * the allocation, exactly as happens when tvb offsets exceed the
	 * copied string.
	 */

	guint8 skew = data[0];
	const uint8_t *content = data + 1;
	size_t content_len = size - 1;

	/* Allocate the buffer at its exact content size (no NUL slack) so that
	 * any over-read is detected. */
	guint8 *buf = (guint8 *) g_malloc(content_len == 0 ? 1 : content_len);
	if (content_len > 0)
		memcpy(buf, content, content_len);

	/* Declared length: the honest content length, possibly over-stated by
	 * a small skew (bounded) to emulate the offset/allocation mismatch
	 * that the dissector can produce. */
	gint honest_len = (gint) content_len;
	gint declared_len = honest_len + (gint)(skew & 0x07); /* up to +7 over-read */

	if (declared_len < 0)
		declared_len = 0;

	/* Count ASCII bytes in the honest (in-bounds) region for the oracle. */
	gsize ascii_count = 0;
	for (size_t i = 0; i < content_len; i++) {
		if (content[i] < 0x80)
			ascii_count++;
	}

	wmem_allocator_t *scope = wmem_allocator_new(WMEM_ALLOCATOR_STRICT);

	/* Case 1: honest length -- must never over-read, result well-formed. */
	{
		guint8 *out = get_utf_8_string(scope, buf, honest_len);
		if (out != NULL) {
			gsize outlen = strlen((const char *)out);
			/* Every ASCII byte contributes exactly one byte to the
			 * output; UNREPL substitutions and multi-byte sequences
			 * only add more.  So output length must be >= the number
			 * of ASCII bytes.  A violation means the decoder dropped
			 * in-bounds data -- a correctness bug. */
			if (outlen < ascii_count) {
				fprintf(stderr,
					"[oracle:utf8-ascii-undercount] out=%zu ascii=%zu len=%d\n",
					(size_t)outlen, (size_t)ascii_count, honest_len);
				abort();
			}
		}
	}

	/* Case 2: declared length (possibly over-stated). This is the sibling
	 * over-read path: get_utf_8_string will dereference continuation bytes
	 * based on 'declared_len' which may exceed the real allocation, so an
	 * over-read of 'buf' is caught by ASAN here -- the same root cause as
	 * the original crash, reached directly through the leaf. */
	(void) get_utf_8_string(scope, buf, declared_len);

	wmem_destroy_allocator(scope);
	g_free(buf);

	return 0;
}
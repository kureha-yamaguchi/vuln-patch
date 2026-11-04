/* fuzzshark.c — sibling-bug harness for get_utf_8_string heap-overflow
 *
 * Root cause: dissect_form_urlencoded() hands get_utf_8_string() a pointer
 * (from get_form_key_value / g_malloc) together with a length derived from
 * tvb offsets.  get_utf_8_string() walks `length` bytes starting at `ptr`,
 * but when a multi-byte UTF-8 lead byte sits at the very end of the buffer
 * the inner `ptr++; *ptr` reads of the continuation bytes can run off the
 * end of the allocation.  Any path that feeds a short/truncated buffer with
 * a trailing multi-byte UTF-8 lead byte into get_utf_8_string is a sibling.
 *
 * This harness drives the real public dissection API (epan_dissect_run)
 * against the urlencoded dissector so the fuzzer can mutate the PoC and
 * reach get_utf_8_string through dissect_form_urlencoded.  It keeps the
 * reference harness's bytes->API mapping: (data,size) becomes the raw
 * packet payload handed to the dissector, no length prefix, no re-encoding.
 */

#include <config.h>

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/packet.h>
#include <epan/prefs.h>
#include <epan/column-info.h>
#include <epan/timestamp.h>
#include <epan/tvbuff.h>
#include <epan/charsets.h>

#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/wslog.h>

#include <wiretap/wtap.h>

static epan_t *fuzz_epan = NULL;
static gboolean fuzz_initialized = FALSE;
static dissector_handle_t urlencoded_handle = NULL;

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
	char *err_msg = NULL;

	ws_log_init("fuzzshark", NULL);

	if (!epan_init(NULL, NULL, FALSE)) {
		return -1;
	}

	/* Load default preferences. */
	prefs_apply_all();

	(void)err_msg;

	/* Find the urlencoded dissector handle: this is what crashes. */
	urlencoded_handle = find_dissector("urlencoded");

	fuzz_epan = fuzz_epan_new();
	if (fuzz_epan == NULL) {
		return -1;
	}

	return 0;
}

/*
 * Oracle: get_utf_8_string must never read past `length` bytes of its input.
 * We can't observe reads directly, but we can run the public converter on an
 * exact-sized heap buffer (so ASAN flags any overread) with a trailing
 * truncated multi-byte lead byte.  This mirrors what dissect_form_urlencoded
 * does and exercises the same root cause independently of the packet path.
 */
static void
oracle_direct_utf8(const uint8_t *data, size_t size)
{
	if (size == 0)
		return;

	/* Allocate an exact-sized buffer so ASAN catches any read past end. */
	guint8 *buf = (guint8 *)g_malloc(size);
	memcpy(buf, data, size);

	/* NULL scope -> malloc-backed wmem; result must be g_freed via wmem? */
	guint8 *out = get_utf_8_string(NULL, buf, (gint)size);

	/* Metamorphic: converting the same bytes again must give an identical
	 * (NUL-terminated) result length.  A correct converter is deterministic. */
	guint8 *out2 = get_utf_8_string(NULL, buf, (gint)size);

	if (out != NULL && out2 != NULL) {
		if (strcmp((const char *)out, (const char *)out2) != 0) {
			fprintf(stderr, "[oracle:utf8-nondeterministic] "
				"get_utf_8_string gave differing results for identical input\n");
			abort();
		}
	}

	/* wmem NULL-allocator strings are freed by wmem_free(NULL, ptr). */
	wmem_free(NULL, out);
	wmem_free(NULL, out2);
	g_free(buf);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!fuzz_initialized) {
		if (fuzz_init() != 0) {
			/* Can't init epan; nothing we can do. */
			return 0;
		}
		fuzz_initialized = TRUE;
	}

	/* --- Direct oracle path: hit get_utf_8_string with an exact buffer. --- */
	oracle_direct_utf8(data, size);

	/* --- Packet path: drive the real dissection API into the urlencoded
	 * dissector (dissect_form_urlencoded -> get_utf_8_string). --------- */
	if (urlencoded_handle != NULL && size > 0) {
		epan_dissect_t *edt;
		wtap_rec rec;
		frame_data fdata;
		tvbuff_t *tvb;

		memset(&rec, 0, sizeof(rec));
		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = 0;
		rec.rec_header.packet_header.caplen = (guint32)size;
		rec.rec_header.packet_header.len = (guint32)size;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_NONE;
		rec.ts.secs = 0;
		rec.ts.nsecs = 0;

		memset(&fdata, 0, sizeof(fdata));
		fdata.pkt_len = (guint32)size;
		fdata.cap_len = (guint32)size;
		fdata.file_off = 0;
		fdata.subnum = 0;
		fdata.num = 1;

		edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

		tvb = tvb_new_real_data(data, (guint)size, (gint)size);

		/* Run the dissector directly via call_dissector; wrap in the
		 * epan packet scope through epan_dissect. We use the handle
		 * directly to steer straight into the urlencoded dissector. */
		TRY_WRAP_BEGIN
		{
			edt->tvb = tvb;
			add_new_data_source(&edt->pi, tvb, "Fuzz Data");
			call_dissector_only(urlencoded_handle, tvb, &edt->pi, edt->tree, NULL);
		}
		TRY_WRAP_END

		epan_dissect_free(edt);
	}

	return 0;
}
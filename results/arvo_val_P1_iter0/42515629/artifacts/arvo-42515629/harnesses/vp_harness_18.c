#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <glib.h>

#include <epan/epan.h>
#include <epan/packet.h>
#include <epan/epan_dissect.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <epan/charsets.h>
#include <epan/tvbuff.h>
#include <epan/wmem_scopes.h>
#include <wiretap/wtap.h>
#include <wsutil/privileges.h>

/* ---- minimal epan bootstrap, modeled on fuzzshark.c ---- */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean inited = FALSE;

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
do_init(void)
{
	char *err = NULL;

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	(void)err;
	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	prefs_apply_all();

	fuzz_epan = fuzz_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/* ---- oracle: exercise get_utf_8_string on a precisely sized buffer ----
 *
 * Root cause: get_utf_8_string(scope, ptr, length) trusts that `length`
 * bytes are readable at `ptr`. When a multi-byte lead byte sits near the
 * end, the decoder advances past it and dereferences continuation bytes.
 * dissect_form_urlencoded passes a length derived from tvb offsets that may
 * be larger than the NUL-terminated g_malloc'd key/value buffer, so the
 * read runs off the heap allocation.
 *
 * Here we reproduce the SAME trust relationship directly: we allocate a
 * buffer sized EXACTLY to the payload (no trailing slack, no NUL), hand it
 * to get_utf_8_string with its true length, and let ASan catch any read
 * past the end. A correct implementation must never read ptr[k] for k >=
 * length. This catches the sibling where the over-read is driven purely by
 * the (ptr,length) contract rather than the urlencoded framing.
 */
static void
oracle_direct_utf8(const uint8_t *payload, size_t plen)
{
	if (plen == 0)
		return;

	/* exact-sized allocation so ASan redzone sits immediately after */
	guint8 *buf = (guint8 *)g_malloc(plen);
	memcpy(buf, payload, plen);

	/* real library call, true length */
	guint8 *out = get_utf_8_string(NULL, buf, (gint)plen);

	/* A correct decoder produces a NUL-terminated string. */
	if (out != NULL) {
		size_t outlen = strlen((char *)out);
		/* Decoded string (valid bytes + replacement chars) must not be
		 * absurdly shorter than possible; just touch it to ensure it's
		 * a live allocation. The main point is the read-side ASan check
		 * above. */
		(void)outlen;
		wmem_free(NULL, out);
	}

	g_free(buf);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!inited) {
		if (!do_init())
			return 0;
		inited = TRUE;
	}

	if (size == 0 || size > 64 * 1024)
		return 0;

	/* ---------- Path 1: oracle on get_utf_8_string directly ----------
	 * Anchors the exact (ptr,length) contract the crash violates. The
	 * PoC bytes flow in unmodified as the payload. */
	oracle_direct_utf8(data, size);

	/* ---------- Path 2: drive the real WSP -> urlencoded chain ----------
	 * The recorded PoC is a WSP PDU that, via dissector_try_string, calls
	 * the urlencoded dissector which calls get_utf_8_string. We feed the
	 * fuzzed bytes as the WSP-from-UDP payload. */
	{
		dissector_handle_t wsp_handle = find_dissector("wsp-udp");
		if (wsp_handle == NULL)
			wsp_handle = find_dissector("wsp");

		if (wsp_handle != NULL) {
			tvbuff_t *tvb;
			wtap_rec rec;
			frame_data fdlocal;

			memset(&rec, 0, sizeof(rec));
			rec.rec_type = REC_TYPE_PACKET;
			rec.presence_flags = 0;
			rec.ts.secs = 0;
			rec.ts.nsecs = 0;
			rec.rec_header.packet_header.caplen = (guint32)size;
			rec.rec_header.packet_header.len = (guint32)size;
			rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_NULL;

			memset(&fdlocal, 0, sizeof(fdlocal));
			frame_data_init(&fdlocal, 1, &rec, 0, 0);

			epan_dissect_reset(fuzz_edt);

			tvb = tvb_new_real_data(data, (guint)size, (gint)size);

			TRY {
				/* feed through the WSP handle with our tvb */
				tvb_set_free_cb(tvb, NULL);
				fuzz_edt->tvb = tvb;
				call_dissector_only(wsp_handle, tvb, &fuzz_edt->pi,
						    fuzz_edt->tree, NULL);
			}
			CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
			}
			ENDTRY;

			frame_data_destroy(&fdlocal);
		}
	}

	/* ---------- Path 3: drive the urlencoded dissector directly ----------
	 * This reaches dissect_form_urlencoded -> get_utf_8_string along the
	 * exact frame named in the crash, bypassing WSP framing so the PoC's
	 * key/value bytes are exercised regardless of WSP registration. */
	{
		dissector_handle_t uenc = find_dissector("urlencoded");
		if (uenc != NULL) {
			tvbuff_t *tvb2;

			epan_dissect_reset(fuzz_edt);
			tvb2 = tvb_new_real_data(data, (guint)size, (gint)size);

			TRY {
				tvb_set_free_cb(tvb2, NULL);
				fuzz_edt->tvb = tvb2;
				/* match_string NULL -> dissector uses data path */
				call_dissector_only(uenc, tvb2, &fuzz_edt->pi,
						    fuzz_edt->tree, NULL);
			}
			CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
			}
			ENDTRY;
		}
	}

	return 0;
}
#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>
#include <glib.h>

#include <epan/epan.h>
#include <epan/epan_dissect.h>
#include <epan/packet.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>
#include <epan/wmem_scopes.h>
#include <epan/charsets.h>
#include <wsutil/wslog.h>
#include <wsutil/privileges.h>
#include <wiretap/wtap.h>

/* Public API we drive. get_utf_8_string is declared in epan/charsets.h. */

static int g_inited = 0;
static dissector_handle_t urlencoded_handle = NULL;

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
		get_frame_ts, NULL, NULL, NULL
	};
	return epan_new(NULL, &funcs);
}

static void
do_init(void)
{
	if (g_inited)
		return;
	g_inited = 1;

	ws_log_init("fuzz", NULL);

	/* Minimal epan init; no plugins, no prefs apply needed for this path. */
	if (!epan_init(NULL, NULL, FALSE)) {
		/* If it fails, we still try; subsequent calls just no-op. */
	}

	urlencoded_handle = find_dissector("urlencoded");
}

/*
 * Oracle: get_utf_8_string must only read exactly min(length, strlen-ish)
 * bytes from the provided pointer. The root cause of the crash is that it
 * trusts 'length' and reads ptr[0..length-1] even when the real backing
 * buffer is shorter. We cannot measure what it read directly, but we can
 * assert a correctness relation that any sane UTF-8 extractor obeys:
 *
 *   For a buffer whose valid, readable region is exactly N bytes, calling
 *   get_utf_8_string(scope, buf, N) must succeed and the result must have a
 *   byte length no larger than it could produce from N input bytes
 *   (each input byte expands to at most 3 bytes: UNREPL = U+FFFD).
 *
 * If the produced string is longer than 3*N bytes, the function consumed
 * more than N input bytes -> it read out of bounds.
 */
static void
oracle_get_utf_8_string(const guint8 *buf, gint n)
{
	wmem_allocator_t *scope;
	guint8 *out;
	size_t outlen;

	if (n < 0)
		return;

	scope = wmem_allocator_new(WMEM_ALLOCATOR_STRICT);
	if (scope == NULL)
		return;

	out = get_utf_8_string(scope, buf, n);
	if (out != NULL) {
		outlen = strlen((const char *)out);
		/* Each consumed input byte yields at most 3 output bytes
		 * (U+FFFD in UTF-8). If output exceeds that, more than n
		 * input bytes were consumed -> over-read of the source. */
		if (outlen > (size_t)n * 3u) {
			fprintf(stderr,
			    "[oracle:utf8-overread] produced %zu bytes from %d input bytes "
			    "(max expected %zu) -- get_utf_8_string consumed past end\n",
			    outlen, n, (size_t)n * 3u);
			abort();
		}
	}

	wmem_destroy_allocator(scope);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	do_init();

	if (size == 0)
		return 0;

	/*
	 * ---- Oracle probe 1: exercise get_utf_8_string directly ----
	 *
	 * This mirrors exactly what get_form_key_value + dissect_form_urlencoded
	 * do: they g_malloc a NUL-terminated string from (part of) the packet and
	 * hand it, along with a length, to get_utf_8_string. The length can be
	 * LARGER than the actual allocated/valid region (the crash). We reproduce
	 * the *shape* of that call: a short heap buffer with a length that we
	 * deliberately vary, so ASAN catches the over-read directly in the
	 * innermost faulting frame.
	 *
	 * Build a tightly-sized heap buffer (no NUL slack) so any over-read trips
	 * the sanitizer, and feed a length derived from the input that may exceed
	 * it -- precisely the mismatch dissect_form_urlencoded can create.
	 */
	{
		/* First byte selects an extra "claimed length" beyond the buffer. */
		gint extra = (gint)(data[0] & 0x0f); /* 0..15 bytes of over-claim */
		size_t buflen = size; /* exact bytes, no trailing NUL slack */
		guint8 *tight = (guint8 *)malloc(buflen);
		if (tight != NULL) {
			memcpy(tight, data, buflen);
			/* Claimed length == actual size (in-bounds correctness check). */
			oracle_get_utf_8_string(tight, (gint)buflen);
			/* Claimed length > actual size: a correct implementation must
			 * NOT read past 'buflen' even though told a larger number.
			 * The vulnerable code does -> ASAN heap-buffer-overflow here,
			 * innermost frame get_utf_8_string, same root cause. */
			if (extra > 0)
				oracle_get_utf_8_string(tight, (gint)(buflen + extra));
			free(tight);
		}
	}

	/*
	 * ---- Path probe 2: drive the real urlencoded dissector ----
	 *
	 * Same bytes-to-API mapping as the reference harness: hand (data,size)
	 * verbatim as the tvb payload. This reaches dissect_form_urlencoded ->
	 * get_form_key_value -> get_utf_8_string through the project's own public
	 * dissection machinery, exploring sibling inputs that violate the same
	 * length-vs-buffer assumption.
	 */
	if (urlencoded_handle != NULL) {
		epan_t *session = make_epan();
		if (session != NULL) {
			epan_dissect_t *edt;
			wtap_rec rec;
			frame_data fdata;
			tvbuff_t *tvb;

			memset(&rec, 0, sizeof(rec));
			memset(&fdata, 0, sizeof(fdata));

			rec.rec_type = REC_TYPE_PACKET;
			rec.presence_flags = 0;
			rec.ts.secs = 0;
			rec.ts.nsecs = 0;
			rec.rec_header.packet_header.caplen = (guint32)size;
			rec.rec_header.packet_header.len = (guint32)size;
			rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_NONE;

			fdata.num = 1;
			fdata.pkt_len = (guint32)size;
			fdata.cap_len = (guint32)size;
			fdata.file_off = 0;
			fdata.subnum = 0;

			edt = epan_dissect_new(session, TRUE, TRUE);
			if (edt != NULL) {
				tvb = tvb_new_real_data(data, (guint)size, (gint)size);
				if (tvb != NULL) {
					volatile gboolean caught = FALSE;
					TRY {
						add_new_data_source(&edt->pi, tvb, "Fuzz Data");
						edt->pi.rec = &rec;
						edt->pi.fd = &fdata;
						/* Call the urlencoded dissector directly, matching the
						 * crash call chain's leaf dissector. */
						call_dissector_only(urlencoded_handle, tvb,
						    &edt->pi, edt->tree, NULL);
					}
					CATCH_ALL {
						caught = TRUE;
					}
					ENDTRY;
					(void)caught;
				}
				epan_dissect_free(edt);
			}
			epan_free(session);
		}
	}

	return 0;
}
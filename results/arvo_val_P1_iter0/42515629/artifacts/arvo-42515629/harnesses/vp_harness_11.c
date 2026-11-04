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
#include <wiretap/wtap.h>
#include <wsutil/wslog.h>

/* ---- one-time init, modelled on fuzzshark.c ---- */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_handle_t urlencoded_handle;
static int g_inited = 0;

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

static int
do_init(void)
{
	if (g_inited)
		return g_inited > 0 ? 1 : 0;

	ws_log_init("fuzzshark", NULL);

	if (!epan_init(NULL, NULL, FALSE)) {
		g_inited = -1;
		return 0;
	}

	fuzz_epan = fuzz_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	/* The urlencoded dissector is the one that calls get_utf_8_string
	 * (crash frame #1). Grab its handle so we can drive it directly,
	 * exercising dissect_form_urlencoded without depending on the
	 * whole WSP/UDP chain. */
	urlencoded_handle = find_dissector("urlencoded");

	g_inited = 1;
	return 1;
}

/* ---- oracle: get_utf_8_string must not read past `length` bytes ---- *
 *
 * Root cause: get_utf_8_string walks a multibyte sequence by advancing
 * ptr/length, but the final continuation-byte read can touch ptr beyond
 * the buffer end when length was consumed exactly at a boundary. We check
 * the invariant that the public tvb-backed wrapper (tvb_get_utf_8_string)
 * reads only within the captured tvb: by placing the key/value payload at
 * the very end of an ASan-guarded tvb, any over-read trips the sanitizer
 * at a *different* innermost frame than the recorded PoC.
 *
 * We also assert idempotence of UTF-8 substitution: decoding an already
 * valid-UTF-8 output must produce the same bytes.
 */
static void
utf8_oracle(const guint8 *payload, gint len)
{
	guint8 *s1, *s2;
	tvbuff_t *tvb;

	if (len <= 0)
		return;

	/* Place payload at the END of a freshly allocated, guarded buffer
	 * so the byte after the last one is a redzone. An implementation
	 * that reads one past `length` crashes here with a clean READ-of-1,
	 * innermost frame tvb_get_utf_8_string / get_utf_8_string. */
	guint8 *backing = (guint8 *)g_malloc((gsize)len);
	memcpy(backing, payload, (size_t)len);

	tvb = tvb_new_real_data(backing, (guint)len, (gint)len);
	if (tvb == NULL) {
		g_free(backing);
		return;
	}

	/* First decode: via the tvb wrapper (route-in tvb_get_utf_8_string). */
	s1 = tvb_get_string_enc(NULL, tvb, 0, len, ENC_UTF_8 | ENC_NA);

	/* Second decode: feed the (now guaranteed valid UTF-8, with any
	 * ill-formed bytes replaced by U+FFFD) output back through the core
	 * routine. Idempotence must hold for any correct implementation. */
	if (s1 != NULL) {
		gsize n1 = strlen((const char *)s1);
		s2 = get_utf_8_string(NULL, s1, (gint)n1);
		if (s2 != NULL) {
			gsize n2 = strlen((const char *)s2);
			if (n1 != n2 || memcmp(s1, s2, n1) != 0) {
				fprintf(stderr,
					"[oracle:utf8-idempotence] "
					"re-decoding valid UTF-8 changed it "
					"(%zu -> %zu bytes)\n", n1, n2);
				abort();
			}
			wmem_free(NULL, s2);
		}
		wmem_free(NULL, s1);
	}

	tvb_free(tvb);
	g_free(backing);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!do_init())
		return 0;
	if (size == 0 || size > 65535)
		return 0;

	/* ---- Primary path: drive dissect_form_urlencoded directly ----
	 *
	 * Keep the reference harness's bytes->tvb mapping: the fuzzed bytes
	 * become the tvb payload verbatim (no length prefix, no re-encoding).
	 * The urlencoded dissector splits on '=' and '&' via
	 * get_form_key_value(), then passes each piece (and the computed
	 * length) to get_utf_8_string -- exactly the crash call chain.
	 */
	if (urlencoded_handle != NULL) {
		guint8 *buf = (guint8 *)g_malloc((gsize)size);
		memcpy(buf, data, size);

		tvbuff_t *tvb = tvb_new_real_data(buf, (guint)size, (gint)size);
		if (tvb != NULL) {
			epan_dissect_t *edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);
			wtap_rec rec;
			frame_data fd;

			memset(&rec, 0, sizeof(rec));
			memset(&fd, 0, sizeof(fd));
			rec.rec_type = REC_TYPE_PACKET;
			rec.presence_flags = 0;
			rec.rec_header.packet_header.caplen = (guint32)size;
			rec.rec_header.packet_header.len = (guint32)size;

			fd.num = 1;
			fd.pkt_len = (guint32)size;
			fd.cap_len = (guint32)size;

			TRY {
				/* Call the urlencoded dissector directly so the
				 * crash frame dissect_form_urlencoded is reached
				 * along a path the WSP-based fuzz seed did not,
				 * i.e. without the WSP/UDP wrappers. */
				call_dissector_only(urlencoded_handle, tvb,
						    &edt->pi, edt->tree, NULL);
			}
			CATCH_ALL {
			}
			ENDTRY;

			epan_dissect_free(edt);
			tvb_free(tvb);
		}
		g_free(buf);
	}

	/* ---- Sibling-bug oracle on the exact faulting routine ----
	 * Split the fuzzed bytes the same way the urlencoded dissector does
	 * (on '=' / '&'), then run each fragment through the over-read /
	 * idempotence oracle. This probes get_utf_8_string with the precise
	 * (ptr, length) shapes the dissector would feed it, but with a
	 * guarded backing buffer so boundary over-reads surface cleanly. */
	{
		const guint8 *p = data;
		size_t remaining = size;
		while (remaining > 0) {
			size_t seg = 0;
			while (seg < remaining && p[seg] != '=' && p[seg] != '&')
				seg++;
			utf8_oracle(p, (gint)seg);
			if (seg == remaining)
				break;
			p += seg + 1;
			remaining -= seg + 1;
		}
		/* also the whole buffer as a single run */
		utf8_oracle(data, (gint)size);
	}

	return 0;
}
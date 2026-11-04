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
#include <epan/charsets.h>
#include <epan/wmem_scopes.h>
#include <epan/prefs.h>
#include <epan/timestamp.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wiretap/wtap.h>

/* ---- minimal epan bring-up, mirroring fuzzshark.c ---- */

static epan_t        *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int            inited = 0;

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
	char *err = NULL;

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}
	(void)err;

	fuzz_epan = fuzz_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);
	return 1;
}

/*
 * Oracle: re-run the exact charset conversion that dissect_form_urlencoded
 * performs, but on a buffer placed so that reads beyond `length` land in
 * unmapped/poisoned memory. get_utf_8_string must only read `length` bytes;
 * a trailing truncated multibyte lead byte is the root cause of the crash.
 *
 * We allocate length bytes and NUL-terminate at [length] the way
 * get_form_key_value does (it stores a C string). The critical property
 * under test: the decoder never reads at offset >= length while scanning
 * a truncated multibyte sequence at the tail.
 */
static void
charset_oracle(const guint8 *payload, gint length)
{
	if (length <= 0)
		return;

	/* Mirror get_form_key_value: it g_mallocs a NUL-terminated buffer.
	 * Use an exact-size allocation + ASan redzone to catch over-read. */
	guint8 *buf = (guint8 *)g_malloc((gsize)length);
	memcpy(buf, payload, (gsize)length);

	/* get_utf_8_string is told length==the key length; it must not
	 * dereference beyond buf[length-1]. Any heap-buffer-overflow here
	 * is the same root cause, reached by a direct public-API path
	 * (charsets.c) distinct from the dissector path. */
	guint8 *out = get_utf_8_string(wmem_packet_scope(), buf, length);

	/* Metamorphic / invariant: decoding an all-ASCII (<0x80) prefix must
	 * reproduce those bytes verbatim; if the decoder mangled a clean
	 * ASCII prefix that would signal a logic error independent of ASan. */
	if (out) {
		gint i;
		for (i = 0; i < length; i++) {
			if (buf[i] >= 0x80)
				break; /* stop at first non-ASCII; rest may be substituted */
			if (out[i] != buf[i]) {
				fprintf(stderr,
					"[oracle:utf8-ascii-prefix] byte %d: in=0x%02x out=0x%02x\n",
					i, buf[i], (guint8)out[i]);
				abort();
			}
		}
	}

	g_free(buf);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!inited) {
		if (!do_init())
			return 0;
		inited = 1;
	}

	if (size == 0)
		return 0;

	wmem_enter_packet_scope();

	/* -------- EXPLORE FIRST: direct public-API route into
	 * get_utf_8_string, a path the dissector-only harness never
	 * takes. Drive it with the raw fuzzed bytes. -------- */
	charset_oracle((const guint8 *)data, (gint)size);

	/* Also probe sub-slices so mutations that only shift the truncated
	 * multibyte lead byte near a boundary still get exercised. */
	if (size >= 2) {
		charset_oracle((const guint8 *)data, (gint)(size - 1));
		charset_oracle((const guint8 *)data + 1, (gint)(size - 1));
	}

	wmem_leave_packet_scope();

	/* -------- ANCHOR: drive the http-urlencoded dissector, the exact
	 * path of the recorded PoC. Same bytes-to-API mapping as the
	 * reference harness (raw buffer, no length prefix, no re-encode). -------- */
	{
		dissector_handle_t h = find_dissector("urlencoded-form");
		if (!h)
			h = find_dissector("http-urlencoded");
		if (h) {
			tvbuff_t *tvb;
			static wtap_rec rec;
			frame_data fd;

			memset(&rec, 0, sizeof(rec));
			rec.rec_type = REC_TYPE_PACKET;
			rec.presence_flags = 0;
			rec.rec_header.packet_header.caplen = (guint32)size;
			rec.rec_header.packet_header.len = (guint32)size;

			memset(&fd, 0, sizeof(fd));
			fd.num = 1;

			wmem_enter_packet_scope();

			epan_dissect_reset(fuzz_edt);

			tvb = tvb_new_real_data(data, (guint)size, (gint)size);

			TRY {
				/* media_str NULL path -> data_name NULL,
				 * still reaches get_form_key_value / get_utf_8_string */
				call_dissector_with_data(h, tvb,
				    &fuzz_edt->pi, fuzz_edt->tree, NULL);
			}
			CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
			}
			ENDTRY;

			wmem_leave_packet_scope();
		}
	}

	return 0;
}
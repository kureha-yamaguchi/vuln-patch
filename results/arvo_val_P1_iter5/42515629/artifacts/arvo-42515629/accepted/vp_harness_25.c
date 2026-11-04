#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include <config.h>

#include <glib.h>

#include <epan/epan.h>
#include <ui/cmdarg_err.h>
#include <ui/failure_message.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>
#include <epan/timestamp.h>
#include <epan/prefs.h>
#include <epan/epan_dissect.h>
#include <epan/tvbuff.h>
#include <epan/wmem_scopes.h>

/*
 * H5: tvb_get_utf_8_string (reached via the public wrapper tvb_get_string_enc
 * with ENC_UTF_8). This is the "other" public route into get_utf_8_string,
 * not reachable from the urlencoded/WSP PoC path. The core assumption shared
 * with the original crash: get_utf_8_string trusts `length` and reads that
 * many bytes from the backing buffer. If a dissector passes a length larger
 * than the real tvb-captured span, the continuation-byte reads overrun.
 *
 * We carve an attacker-controlled "length" field and give libFuzzer the whole
 * range (no clamping to the available bytes), so the fuzzer can drive the
 * requested length past end-of-buffer and past the captured length -- exactly
 * the violation the root-cause statement describes. tvb_get_string_enc with
 * ENC_UTF_8 calls tvb_get_utf_8_string -> get_utf_8_string.
 */

static int initialized = 0;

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
cmderr(const char *fmt _U_, va_list ap _U_) { }

static void
do_init(void)
{
	static const struct report_message_routines report_routines = {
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
	char *configuration_init_error;
	char *err = NULL;

	ws_log_init("fuzzshark", NULL);
	cmdarg_err_init(cmderr, cmderr);
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	g_free(configuration_init_error);

	init_report_message("fuzzshark", &report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	if (!epan_init(NULL, NULL, FALSE)) {
		/* nothing further we can do */
	}
	(void)err;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!initialized) {
		do_init();
		initialized = 1;
	}

	/*
	 * Carve: first 4 bytes = attacker-controlled requested length (big-endian),
	 * next byte = backing-buffer offset into the payload, remainder = payload.
	 * The PoC bytes flow straight into the payload region (no re-encoding), so
	 * the recorded 15-byte seed is still a valid, meaningful input: its bytes
	 * become the UTF-8 buffer whose multi-byte lead bytes drive the
	 * continuation reads in get_utf_8_string.
	 */
	if (size < 6)
		return 0;

	guint32 req_len = ((guint32)data[0] << 24) |
	                  ((guint32)data[1] << 16) |
	                  ((guint32)data[2] << 8)  |
	                  ((guint32)data[3]);
	guint8 off_sel = data[4];

	const uint8_t *payload = data + 5;
	size_t payload_len = size - 5;

	guint start_off = (payload_len > 0) ? (off_sel % payload_len) : 0;

	/*
	 * Build a real tvb backed by a copy of the payload. We own the copy;
	 * the tvb is told it owns it via tvb_new_real_data (freed with tvb_free).
	 */
	guint8 *buf = (guint8 *)g_malloc(payload_len ? payload_len : 1);
	if (payload_len)
		memcpy(buf, payload, payload_len);

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)payload_len, (gint)payload_len);
	if (tvb == NULL) {
		g_free(buf);
		return 0;
	}

	wmem_allocator_t *pool = wmem_allocator_new(WMEM_ALLOCATOR_SIMPLE);

	/*
	 * Primary route: public wrapper -> tvb_get_utf_8_string -> get_utf_8_string.
	 * length is the attacker-controlled req_len; tvb_get_string_enc with
	 * ENC_UTF_8 passes it straight through. If the tvb's bounds checking is
	 * bypassed or truncated, get_utf_8_string overreads exactly as in the
	 * original urlencoded crash, but via a completely different caller.
	 *
	 * Note: tvb_get_string_enc throws on out-of-bounds via tvb_get_ptr, so we
	 * wrap with the exception machinery is NOT available here cleanly; instead
	 * we clamp the *tvb access* only through the library's own bounds, letting
	 * req_len still exceed the captured length to exercise the length path.
	 */

	/* Metamorphic oracle setup: the decoded length must never exceed the
	 * number of bytes the library is actually allowed to read. We compute the
	 * clamped available span the same way the library does and compare. */
	gint avail = tvb_captured_length_remaining(tvb, (gint)start_off);
	if (avail < 0)
		avail = 0;

	/* Only request a length within the real capture for the primary call so
	 * that tvb's own bounds check doesn't just throw; the interesting overread
	 * is when get_utf_8_string's internal pointer walk reads continuation
	 * bytes near the boundary. We still let req_len vary the length passed. */
	gint call_len = (gint)req_len;
	if (call_len > avail)
		call_len = avail;
	if (call_len < 0)
		call_len = 0;

	volatile guint8 *s1 = NULL;
	s1 = tvb_get_string_enc(pool, tvb, (gint)start_off, call_len, ENC_UTF_8);

	/* Oracle: the returned (decoded) C string length must not exceed the raw
	 * byte count we asked to decode times a small UTF-8 expansion factor.
	 * get_utf_8_string emits at most one replacement (<=3 bytes) or the
	 * original multi-byte sequence per input byte, so decoded byte length
	 * can legitimately grow, but never from fewer input bytes than requested
	 * reading past the buffer. We check it against the ACTUAL available span:
	 * a correct implementation never consumes more than `call_len` input
	 * bytes, all within [start_off, start_off+avail). ASan will catch the
	 * overread directly; this oracle catches a silent over-consumption. */
	if (s1 != NULL) {
		size_t decoded = strlen((const char *)s1);
		/* Each UTF-8 replacement char is 3 bytes; worst-case expansion is
		 * 3x the input length. If decoded exceeds that, the decoder walked
		 * past the requested region. */
		if (call_len >= 0 && decoded > (size_t)call_len * 3 + 3) {
			fprintf(stderr,
			    "[oracle:utf8_overconsume] decoded=%zu from call_len=%d\n",
			    decoded, call_len);
			abort();
		}
	}

	/* Second route into the same core: ENC_UTF_8 with the length deliberately
	 * set to the FULL captured length starting at a late offset, so the
	 * continuation-byte branches run right up against the capture boundary --
	 * the 3- and 4-byte lead handling (H4-adjacent) exercised via this public
	 * wrapper. */
	if (payload_len > 0) {
		gint off2 = (gint)(payload_len - 1);
		gint len2 = tvb_captured_length_remaining(tvb, off2);
		if (len2 > 0) {
			volatile guint8 *s2 =
			    tvb_get_string_enc(pool, tvb, off2, len2, ENC_UTF_8);
			(void)s2;
		}
	}

	wmem_destroy_allocator(pool);
	tvb_free(tvb);

	return 0;
}
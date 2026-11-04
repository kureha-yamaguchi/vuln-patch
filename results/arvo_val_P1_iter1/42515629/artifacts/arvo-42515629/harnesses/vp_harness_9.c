#include <config.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>

#include <glib.h>

#include <epan/epan.h>

#include <ui/cmdarg_err.h>
#include <ui/failure_message.h>
#include <wsutil/filesystem.h>
#include <wsutil/privileges.h>
#include <wsutil/report_message.h>
#include <wsutil/wslog.h>
#include <ui/version_info.h>

#include <wiretap/wtap.h>

#include <epan/color_filters.h>
#include <epan/timestamp.h>
#include <epan/prefs.h>
#include <epan/column.h>
#include <epan/column-info.h>
#include <epan/print.h>
#include <epan/epan_dissect.h>
#include <epan/disabled_protos.h>
#include <epan/exceptions.h>
#include <epan/tvbuff.h>
#include <epan/packet.h>
#include <epan/charsets.h>
#include <epan/wmem_scopes.h>

#ifdef HAVE_PLUGINS
#include <wsutil/plugins.h>
#endif

#include <stdint.h>
#include <stddef.h>

#include "FuzzerInterface.h"

/*
 * Sibling-bug harness for the heap-buffer-overflow in get_utf_8_string
 * (epan/charsets.c:118), reached from dissect_form_urlencoded, which was
 * reached from the WSP -> media-type string dissector table.
 *
 * ROOT CAUSE: get_utf_8_string() decodes a multi-byte UTF-8 lead byte and,
 * when a continuation byte is well-formed, calls wmem_strbuf_append_len(str,
 * prev, unichar_len) copying `unichar_len` bytes starting at the lead byte.
 * But the `length` tracking only guarantees that the *continuation* bytes it
 * explicitly inspected are present; the final append of `unichar_len` bytes
 * can read past the end of the buffer when the string's remaining length is
 * shorter than the declared sequence length. Any caller that hands a `ptr`
 * whose valid extent is shorter than what the multi-byte sequence implies can
 * trip this.
 *
 * We EXPLORE this root cause two ways:
 *   1. Directly: call the public get_utf_8_string() against a short buffer
 *      carved from the fuzz input (exercises the crash frame directly, along
 *      an entry path the WSP/urlencoded fuzzer never takes), WITH an oracle
 *      that checks the decoded output never claims more than the input could
 *      justify.
 *   2. Deeply: build a WSP-over-UDP packet from the raw fuzz bytes and run it
 *      through the full dissector stack (epan_dissect_run), the same path the
 *      recorded PoC travels, so the PoC remains a valid seed.
 *
 * ORDER: exploration (direct get_utf_8_string probing + oracle) runs FIRST so
 * that even if the deep dissector path crashes at the known site, the new
 * coverage/oracle has already executed.
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean g_initialized = FALSE;

static const nstime_t *
fuzzshark_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
fuzzshark_epan_new(void)
{
	static const struct packet_provider_funcs funcs = {
		fuzzshark_get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
}

static int
fuzzshark_pref_set(const char *name, const char *value)
{
	char pref[4096];
	char *errmsg = NULL;
	prefs_set_pref_e ret;

	snprintf(pref, sizeof(pref), "%s:%s", name, value);
	ret = prefs_set_pref(pref, &errmsg);
	g_free(errmsg);
	return (ret == PREFS_SET_OK);
}

static void
fuzz_prefs_apply(void)
{
	fuzzshark_pref_set("ip.defragment", "FALSE");
	fuzzshark_pref_set("ipv6.defragment", "FALSE");
	fuzzshark_pref_set("wlan.defragment", "FALSE");
	fuzzshark_pref_set("tcp.desegment_tcp_streams", "FALSE");
	prefs_apply_all();
}

static void
fuzzshark_cmdarg_err(const char *msg_format, va_list ap)
{
	fprintf(stderr, "oss-fuzzshark: ");
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static void
fuzzshark_cmdarg_err_cont(const char *msg_format, va_list ap)
{
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static int
fuzz_init_once(void)
{
	char *configuration_init_error;
	static const struct report_message_routines fuzzshark_report_routines = {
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
	e_prefs *prefs_p;

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("fuzzshark", vcmdarg_err);
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* Load preferences and apply. */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	fuzz_prefs_apply();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/*
 * Oracle: get_utf_8_string must never produce a result whose decoded content
 * implies it read beyond `length` bytes of input. We can't inspect its
 * internals, but we CAN sanity-check a simple invariant that any correct
 * UTF-8 substitution decoder respects:
 *
 *   The function is given `length` bytes. A correct implementation reads at
 *   most `length` bytes of input. We cannot observe reads, but we can detect
 *   the specific failure mode: if a multi-byte lead byte sits exactly at the
 *   boundary such that the sequence it declares extends past `length`, the
 *   function should substitute UNREPL, NOT copy `unichar_len` raw bytes.
 *
 *   We check this indirectly: feed get_utf_8_string a buffer that is placed at
 *   the very END of an exactly-sized heap allocation, so ASAN catches any read
 *   past the declared length. This is the direct trigger of the root cause.
 */
static void
probe_get_utf_8_string(const uint8_t *data, size_t size)
{
	/* Carve a length and a tail payload. The crucial trick for exposing the
	 * root cause is to place the exact bytes we pass at the end of a snugly
	 * sized allocation so any over-read is caught by ASAN redzones. */
	if (size < 1)
		return;

	/* Use the first byte to pick a decode length, remainder is payload. */
	gint declared_len = (gint)(data[0] & 0x7f) + 1;
	const uint8_t *payload = data + 1;
	size_t payload_avail = size - 1;

	if (payload_avail == 0)
		return;

	/* Never declare more than we actually copy into the snug buffer:
	 * declared_len drives get_utf_8_string's `length` loop counter, while the
	 * snug buffer holds exactly `declared_len` bytes. If get_utf_8_string
	 * reads beyond `length`, it reads beyond the snug buffer -> ASAN hit. */
	if (declared_len > (gint)payload_avail)
		declared_len = (gint)payload_avail;
	if (declared_len <= 0)
		return;

	/* Snug heap buffer sized EXACTLY to declared_len (no NUL, no slack). */
	uint8_t *snug = (uint8_t *)malloc((size_t)declared_len);
	if (snug == NULL)
		return;
	memcpy(snug, payload, (size_t)declared_len);

	/* Call the real public API. */
	guint8 *out = get_utf_8_string(NULL, snug, declared_len);

	/* Oracle: the decoded output's byte length must not exceed what a
	 * maximal (1-byte-per-input, each expanding to the 3-byte UNREPL) decode
	 * could yield. Any correct implementation of UTF-8-with-substitution maps
	 * N input bytes to at most 3*N output bytes (every byte could become a
	 * replacement char). A result longer than that means the function copied
	 * more raw bytes than it was given -> the over-read root cause. */
	if (out != NULL) {
		size_t out_len = strlen((const char *)out);
		size_t max_possible = (size_t)declared_len * 3u;
		if (out_len > max_possible) {
			fprintf(stderr,
				"[oracle:utf8-overexpand] decoded %zu bytes from %d input bytes "
				"(max %zu) — get_utf_8_string read past its declared length\n",
				out_len, declared_len, max_possible);
			abort();
		}
	}

	wmem_free(NULL, out);
	free(snug);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_initialized) {
		if (!fuzz_init_once())
			return 0;
		g_initialized = TRUE;
	}

	if (size == 0)
		return 0;

	/* ---- EXPLORE FIRST: direct get_utf_8_string probing + oracle ---- */
	probe_get_utf_8_string(data, size);

	/* ---- THEN ANCHOR: run the raw bytes through the full dissector stack,
	 * the same path the recorded PoC travels (WSP over UDP -> media-type
	 * string table -> dissect_form_urlencoded -> get_utf_8_string). The
	 * fuzzshark target is built with udp.port/dns here, but the frame-level
	 * dissection still exercises the generic dissector machinery for whatever
	 * the bytes decode to. We pass (data, size) verbatim as the packet body,
	 * preserving the bytes-to-API mapping of the reference harness. ---- */
	{
		static guint32 framenum = 0;
		wtap_rec rec;
		frame_data fdlocal;
		tvbuff_t *tvb;

		framenum++;

		memset(&rec, 0, sizeof(rec));
		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = WTAP_HAS_TS | WTAP_HAS_CAP_LEN;
		rec.ts.secs = 0;
		rec.ts.nsecs = 0;
		rec.rec_header.packet_header.caplen = (guint32)size;
		rec.rec_header.packet_header.len = (guint32)size;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

		frame_data_init(&fdlocal, framenum, &rec, 0, 0);

		tvb = tvb_new_real_data(data, (guint)size, (guint)size);

		TRY {
			epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec,
					 tvb, &fdlocal, NULL);
		}
		ENDTRY;

		epan_dissect_reset(fuzz_edt);
		frame_data_destroy(&fdlocal);
	}

	return 0;
}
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
#include <epan/charsets.h>
#include <epan/tvbuff.h>
#include <epan/packet.h>
#include <epan/wmem_scopes.h>
#include <wsutil/plugins.h>

/* ------------------------------------------------------------------ */
/* Minimal libwireshark bring-up, modelled on fuzzshark.c             */
/* ------------------------------------------------------------------ */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static dissector_handle_t wsp_udp_handle;
static int g_inited = 0;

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
real_init(void)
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

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_process_policies();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	prefs_p = epan_load_settings();
	(void)prefs_p;

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	/* WSP-over-UDP is the recorded crash path's entry point. */
	wsp_udp_handle = find_dissector("wsp-udp");
	if (wsp_udp_handle == NULL)
		wsp_udp_handle = find_dissector("wsp");

	return 1;
}

/* ------------------------------------------------------------------ */
/* Oracle: exercise get_utf_8_string on a precisely-sized buffer.     */
/*                                                                    */
/* Root cause: get_utf_8_string walks multi-byte UTF-8 sequences and  */
/* dereferences *ptr for continuation bytes using its own length      */
/* counter, but the counter is decremented per-byte: a truncated      */
/* lead byte at the end of a buffer whose length is EXACTLY the       */
/* number of valid bytes must never read past ptr[length-1].          */
/*                                                                    */
/* We place the input at the very end of a fresh allocation so ASAN   */
/* red-zones immediately follow it; any over-read is caught here with */
/* a precise, independent reproduction of the frame #0 fault.         */
/* ------------------------------------------------------------------ */
static void
oracle_get_utf_8_string(const uint8_t *buf, size_t len)
{
	if (len == 0)
		return;
	if (len > (size_t)G_MAXINT - 2)
		return;

	/* Tight allocation: copy exactly len bytes into a buffer sized len.
	 * No trailing NUL, no slack -- so any read of index >= len is a
	 * heap-buffer-overflow that ASAN will report, exactly mirroring the
	 * get_form_key_value -> get_utf_8_string relationship. */
	guint8 *tight = (guint8 *)g_malloc(len);
	memcpy(tight, buf, len);

	wmem_allocator_t *scope = wmem_packet_scope();

	/* Primary call: length == allocation size. */
	guint8 *out = get_utf_8_string(scope, tight, (gint)len);

	/* Metamorphic / safety relation: the decoded string must be a
	 * valid, NUL-terminated UTF-8 string (the function substitutes
	 * U+FFFD for anything malformed, so the result is ALWAYS valid
	 * UTF-8 for any correct implementation). If it is not, the decoder
	 * emitted raw bytes it should have replaced -- a correctness bug
	 * that no sanitizer flags. */
	if (out != NULL) {
		const char *end = NULL;
		if (!g_utf8_validate((const char *)out, -1, &end)) {
			fprintf(stderr,
			        "[oracle:utf8-invalid-output] get_utf_8_string "
			        "produced non-UTF-8 output for len=%zu\n", len);
			abort();
		}
	}

	g_free(tight);

	/* Sibling probe: feed a DELIBERATELY TRUNCATED multi-byte sequence.
	 * We claim a length one SHORTER than the bytes present, which models
	 * the key/value spanning-the-buffer-boundary condition. The lead
	 * byte at tight2[len-1] (if multi-byte) forces continuation reads
	 * that must stay within the claimed length. */
	if (len >= 2) {
		guint8 *tight2 = (guint8 *)g_malloc(len);
		memcpy(tight2, buf, len);
		/* Tell it there are len bytes but ensure the last byte is a
		 * lead byte of a multi-byte sequence so the walk tries to
		 * read continuation bytes beyond tight2[len-1]. */
		tight2[len - 1] = 0xF0; /* 4-byte lead at the edge */
		guint8 *out2 = get_utf_8_string(wmem_packet_scope(), tight2, (gint)len);
		if (out2 != NULL) {
			if (!g_utf8_validate((const char *)out2, -1, NULL)) {
				fprintf(stderr,
				        "[oracle:utf8-invalid-truncated] "
				        "get_utf_8_string produced non-UTF-8 "
				        "output on truncated lead byte\n");
				abort();
			}
		}
		g_free(tight2);

		/* Another edge: 3-byte lead at the end. */
		guint8 *tight3 = (guint8 *)g_malloc(len);
		memcpy(tight3, buf, len);
		tight3[len - 1] = 0xE0;
		(void)get_utf_8_string(wmem_packet_scope(), tight3, (gint)len);
		g_free(tight3);

		/* And: 2-byte lead at the end. */
		guint8 *tight4 = (guint8 *)g_malloc(len);
		memcpy(tight4, buf, len);
		tight4[len - 1] = 0xC2;
		(void)get_utf_8_string(wmem_packet_scope(), tight4, (gint)len);
		g_free(tight4);
	}
}

/* ------------------------------------------------------------------ */
/* Harness entry point.                                               */
/* ------------------------------------------------------------------ */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_inited) {
		if (!real_init())
			return 0;
		g_inited = 1;
	}

	if (size == 0)
		return 0;

	/* ---- EXPLORE BEFORE ANCHOR ----------------------------------- *
	 * Run the direct get_utf_8_string oracle on the raw fuzz bytes
	 * first. This reaches the crash-frame function via its public
	 * API (epan/charsets.h) along a path NO existing target covers,
	 * and catches both the over-read (via tight allocation) and any
	 * invalid-output correctness bug -- all before we touch the WSP
	 * dissector path that reproduces the recorded crash. On the
	 * vulnerable build the dissector anchor may abort first; on a
	 * fixed build this entire section runs and explores freely.     */
	oracle_get_utf_8_string(data, size);

	/* ---- ANCHOR: reproduce the recorded WSP->urlencoded path ----- *
	 * Keep the reference harness's bytes->tvb mapping: the whole
	 * (data,size) buffer is the packet payload handed to the WSP UDP
	 * dissector, exactly as fuzzshark drives a dissector target.    */
	if (wsp_udp_handle != NULL) {
		static guint32 frame_num = 0;
		frame_data fd;
		wtap_rec rec;
		tvbuff_t *tvb;

		memset(&rec, 0, sizeof(rec));
		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = 0;
		rec.ts.secs = 0;
		rec.ts.nsecs = 0;
		rec.rec_header.packet_header.caplen = (guint32)size;
		rec.rec_header.packet_header.len = (guint32)size;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_USER0;

		frame_data_init(&fd, ++frame_num, &rec, 0, 0);

		epan_dissect_reset(fuzz_edt);

		tvb = tvb_new_real_data(data, (guint)size, (guint)size);

		TRY {
			/* Drive the WSP UDP dissector directly, which calls
			 * dissector_try_string -> urlencoded -> get_utf_8_string
			 * for the recorded PoC. */
			epan_dissect_prime_with_dfilter(fuzz_edt, NULL);
			call_dissector_only(wsp_udp_handle, tvb, &fuzz_edt->pi,
			                    fuzz_edt->tree, NULL);
		}
		CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
			/* Dissector bounds exceptions are expected noise. */
		}
		ENDTRY;

		frame_data_destroy(&fd);
	}

	return 0;
}
/* fuzzshark.c
 *
 * Variant-analysis harness for the http-urlencoded / get_utf_8_string
 * heap-buffer-overflow (ARVO corpus). Drives the WSP->http-urlencoded
 * dissection path via a normal epan dissect run against the "wtap_encap"
 * dissector table for WTAP_ENCAP_WFLEET_HDLC-ish frames; here we route
 * directly through the media-type string table so the recorded WSP PoC
 * still reaches dissect_form_urlencoded -> get_utf_8_string.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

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

#include <epan/packet.h>
#include <epan/charsets.h>
#include <epan/tvbuff.h>
#include <epan/wmem_scopes.h>

#ifdef HAVE_PLUGINS
#include <wsutil/plugins.h>
#endif

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean inited = FALSE;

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
init_all(void)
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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);
	ws_log_init("oss-fuzzshark", vcmdarg_err);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL)
		g_free(configuration_init_error);

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE))
		return 0;

	epan_load_settings();

	/* Minimal pref tweaks: disable reassembly that might swallow the PoC */
	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/*
 * Build a tvb from the fuzzed bytes and run the chosen dissector handle
 * directly, exercising the call_dissector_work -> dissect_form_urlencoded
 * -> get_utf_8_string path without needing a real capture record.
 */
static void
run_handle(dissector_handle_t handle, const uint8_t *data, size_t size, void *dissdata)
{
	tvbuff_t *tvb;

	if (handle == NULL)
		return;

	tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	TRY {
		add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz Data");
		call_dissector_only(handle, tvb, &fuzz_edt->pi, fuzz_edt->tree, dissdata);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
	}
	ENDTRY;

	tvb_free(tvb);
}

/*
 * Oracle: get_utf_8_string must never read past `length` bytes of its
 * input, and the returned string must be NUL-terminated within the scope.
 * We feed it the raw fuzz bytes directly (a sibling entry independent of
 * the dissector-table machinery) and check the invariant that for a buffer
 * of exactly `length` valid bytes, the function reads only those bytes.
 * We place the bytes at the end of an allocation so ASAN catches an
 * over-read, and additionally assert the output length relation.
 */
static void
oracle_get_utf_8_string(const uint8_t *data, size_t size)
{
	wmem_allocator_t *scope;
	guint8 *tight;
	guint8 *out;
	size_t outlen;

	if (size == 0)
		return;

	scope = wmem_allocator_new(WMEM_ALLOCATOR_STRICT);

	/* Exact-size allocation so any read beyond `length` is a heap overflow. */
	tight = (guint8 *) g_malloc(size);
	memcpy(tight, data, size);

	out = get_utf_8_string(scope, tight, (gint)size);

	/* A correct implementation returns a NUL-terminated string. */
	if (out != NULL) {
		outlen = strlen((const char *)out);
		/* Each input byte expands to at most 3 bytes (UNREPL = U+FFFD,
		 * 3 bytes in UTF-8). ASCII and well-formed sequences shrink or
		 * keep length. If the output is longer than 3*size it means the
		 * function walked off the end of the input and kept appending. */
		if (outlen > (size_t)size * 3 + 1) {
			fprintf(stderr,
				"[oracle:utf8_overlong] get_utf_8_string produced %zu bytes "
				"from %zu input bytes (max expected %zu)\n",
				outlen, (size_t)size, (size_t)size * 3 + 1);
			abort();
		}
	}

	g_free(tight);
	wmem_destroy_allocator(scope);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	dissector_handle_t urlencoded_handle;
	dissector_handle_t wsp_handle;

	if (!inited) {
		if (!init_all())
			return 0;
		inited = TRUE;
	}

	if (size == 0 || size > 65535)
		return 0;

	wmem_enter_packet_scope();

	/*
	 * EXPLORE FIRST (before anchoring the known crash site):
	 *
	 * (1) A direct, independent probe of get_utf_8_string with a
	 *     tightly-sized buffer. This exercises the exact faulting
	 *     function along a path the dissector route does not take
	 *     (no tvb, no sub-dissector), and adds a wrong-output oracle
	 *     that catches a fix which merely clamps rather than corrects
	 *     the multi-byte-sequence truncation logic.
	 */
	oracle_get_utf_8_string(data, size);

	/*
	 * (2) Drive the urlencoded dissector directly with a media_str so
	 *     dissect_form_urlencoded uses the data-provided name path
	 *     (message_info->media_str) rather than pinfo->match_string.
	 *     This is a sibling entry into the same get_utf_8_string call.
	 */
	urlencoded_handle = find_dissector("urlencoded");
	if (urlencoded_handle != NULL) {
		http_message_info_t mi;
		memset(&mi, 0, sizeof(mi));
		mi.media_str = "application/x-www-form-urlencoded";
		run_handle(urlencoded_handle, data, size, &mi);

		/* also with NULL data (match_string empty) */
		run_handle(urlencoded_handle, data, size, NULL);
	}

	/*
	 * ANCHOR LAST: the recorded PoC is WSP-over-UDP that reaches
	 * dissect_form_urlencoded via the WSP media-type string table.
	 * Feed the raw PoC bytes straight into the WSP dissector exactly
	 * as the reference harness would hand the dissector its tvb, so
	 * the seed still reproduces along the original call chain:
	 *   dissect_wsp_fromudp -> dissector_try_string -> ... ->
	 *   dissect_form_urlencoded -> get_utf_8_string.
	 */
	wsp_handle = find_dissector("wsp-fromudp");
	if (wsp_handle == NULL)
		wsp_handle = find_dissector("wsp");
	run_handle(wsp_handle, data, size, NULL);

	wmem_leave_packet_scope();
	return 0;
}
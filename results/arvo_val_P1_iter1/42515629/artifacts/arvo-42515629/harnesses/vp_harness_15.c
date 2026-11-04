#include <config.h>

#include <stdint.h>
#include <stddef.h>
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
#include <epan/tvbuff.h>
#include <epan/proto.h>
#include <epan/exceptions.h>
#include <epan/charsets.h>
#include <epan/wmem_scopes.h>

#ifdef HAVE_PLUGINS
#include <wsutil/plugins.h>
#endif

#include "FuzzerInterface.h"

/*
 * Sibling-bug harness for the get_utf_8_string heap-buffer-overflow reached
 * via dissect_form_urlencoded (packet-http-urlencoded.c).
 *
 * Root cause: get_utf_8_string() is handed a (ptr, length) pair where the
 * buffer behind ptr is shorter than `length`, and the multi-byte UTF-8
 * continuation-byte reads walk past the allocation. The urlencoded dissector
 * computes `length` from tvb offsets (next_offset - offset) but passes a
 * g_malloc'd C string (get_form_key_value) whose real byte count can differ,
 * so a 1-byte over-read happens on the last multi-byte sequence.
 *
 * Strategy:
 *   - EXPLORE first: drive get_utf_8_string() directly over the fuzzed bytes
 *     through the public charsets API (get_utf_8_string is exported), with an
 *     honest length, and run a metamorphic / safety oracle on its behaviour
 *     relative to the real buffer bounds.
 *   - THEN ANCHOR: feed the same bytes into the urlencoded dissector handle so
 *     the original crash path is exercised.
 */

static epan_t        *fuzz_epan;
static epan_dissect_t *fuzz_edt;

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

static int            g_initialized = 0;
static dissector_handle_t g_urlencoded_handle = NULL;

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

	ws_log_init("fuzzshark", NULL);
	cmdarg_err_init(NULL, NULL);
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	epan_load_settings();

	prefs_apply_all();
	fuzz_prefs_apply();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, FALSE);

	g_urlencoded_handle = find_dissector("urlencoded");

	return 1;
}

/*
 * EXPLORE: run the exported get_utf_8_string() directly with a correct length,
 * plus a bounds oracle. We allocate the input in its own exact-sized buffer so
 * ASan brackets it; if get_utf_8_string over-reads its honest length it is a
 * genuine sibling of the reported bug (same function, same multi-byte walk,
 * but reached without the urlencoded length mismatch).
 */
static void
explore_get_utf_8_string(const uint8_t *data, size_t size)
{
	if (size == 0)
		return;

	/* Exact-size copy so ASan red-zones bracket the buffer tightly. */
	guint8 *buf = (guint8 *) g_malloc(size);
	memcpy(buf, data, size);

	/* Honest length: never larger than the real allocation. */
	guint8 *out = get_utf_8_string(NULL, buf, (gint) size);

	/* Oracle: the decoded string must be a valid NUL-terminated C string,
	 * and must never be empty for non-empty ASCII-only input. For any
	 * correct implementation, decoding pure ASCII must round-trip byte for
	 * byte (ASCII < 0x80 is appended verbatim). */
	if (out != NULL) {
		int all_ascii = 1;
		for (size_t i = 0; i < size; i++) {
			if (data[i] == 0 || data[i] >= 0x80) { all_ascii = 0; break; }
		}
		if (all_ascii) {
			size_t olen = strlen((const char *) out);
			if (olen != size || memcmp(out, data, size) != 0) {
				fprintf(stderr,
				    "[oracle:utf8-ascii-roundtrip] pure-ASCII input not preserved: in=%zu out=%zu\n",
				    size, olen);
				abort();
			}
		}
		wmem_free(NULL, out);
	}

	/* Zero-length edge: must not read buf at all. */
	guint8 *empty = get_utf_8_string(NULL, buf, 0);
	if (empty != NULL)
		wmem_free(NULL, empty);

	g_free(buf);
}

static int
run_urlencoded(const uint8_t *data, size_t size)
{
	tvbuff_t   *tvb;
	frame_data  fdlocal;
	wtap_rec    rec;
	int         ret = 0;

	if (g_urlencoded_handle == NULL)
		return 0;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.rec_header.packet_header.caplen = (guint32) size;
	rec.rec_header.packet_header.len = (guint32) size;

	memset(&fdlocal, 0, sizeof(fdlocal));
	fdlocal.num = 1;
	fdlocal.pkt_len = (guint32) size;
	fdlocal.cap_len = (guint32) size;

	epan_dissect_reset(fuzz_edt);

	TRY {
		tvb = tvb_new_real_data(data, (guint) size, (gint) size);

		/* Set up pinfo state and call the urlencoded dissector directly.
		 * We call through the handle so dissect_form_urlencoded runs,
		 * which is the anchored crash path. */
		packet_info *pinfo = &fuzz_edt->pi;
		pinfo->fd = &fdlocal;
		pinfo->rec = &rec;
		pinfo->num = 1;
		pinfo->pool = fuzz_edt->pi.pool;
		pinfo->layers = wmem_list_new(pinfo->pool);
		pinfo->match_string = "application/x-www-form-urlencoded";

		add_new_data_source(pinfo, tvb, "Frame");

		ret = call_dissector_only(g_urlencoded_handle, tvb, pinfo,
		                          fuzz_edt->tree, NULL);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
	}
	ENDTRY;

	return ret;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_initialized) {
		if (!init_all())
			return 0;
		g_initialized = 1;
	}

	if (size == 0)
		return 0;

	/* EXPLORE BEFORE ANCHOR: exercise get_utf_8_string directly plus oracle. */
	explore_get_utf_8_string(data, size);

	/* ANCHOR: original crash path through dissect_form_urlencoded. */
	run_urlencoded(data, size);

	return 0;
}
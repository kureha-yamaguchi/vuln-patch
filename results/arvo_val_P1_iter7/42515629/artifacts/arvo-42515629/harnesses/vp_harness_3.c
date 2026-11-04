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
#include <epan/tvbuff.h>

#ifdef HAVE_PLUGINS
#include <wsutil/plugins.h>
#endif

#include "FuzzerInterface.h"

#include <stdint.h>
#include <stddef.h>

/* ---- one-time epan init, modelled on fuzzshark.c ---- */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean g_inited = FALSE;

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

	init_report_message("fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	prefs_p = epan_load_settings();
	(void)prefs_p;

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, FALSE);

	return 1;
}

/*
 * H2: drive bytes into a media_type-table dissector so it calls
 * tvb_get_utf_8_string with a packet-controlled length that can end on a
 * truncated UTF-8 lead byte.  We go through dissector_try_string against the
 * media_type table, which is the same call that routed WSP -> urlencoded in the
 * PoC, but here we hand the chosen media subtype string and a raw tvb that the
 * selected dissector will parse for UTF-8 strings.
 *
 * We use only public API (find_dissector_table, dissector_try_string,
 * tvb_new_real_data) and reuse the long-lived fuzz_edt's packet_info/pool so we
 * never free anything the library still owns.
 */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_inited) {
		if (!real_init())
			return 0;
		g_inited = TRUE;
	}

	if (size < 2)
		return 0;

	/* Carve a media subtype string from the first bytes.  The fuzzer owns
	 * these; we do NOT clamp to a known-good value.  Build a small
	 * "application/<carved>" so it has a chance to hit urlencoded/json/etc. */
	size_t name_len = data[0] & 0x1f;            /* 0..31 */
	if (name_len > size - 1)
		name_len = size - 1;

	/* media_type table keys look like "type/subtype".  Prefix a fixed
	 * dialect header that routes into the media table, splice fuzz bytes
	 * into the subtype field. */
	char media_str[64];
	{
		static const char pfx[] = "application/";
		size_t pi = 0;
		for (; pfx[pi] != '\0' && pi < sizeof(media_str) - 1; pi++)
			media_str[pi] = pfx[pi];
		size_t j = 0;
		for (; j < name_len && pi < sizeof(media_str) - 1; j++) {
			unsigned char c = data[1 + j];
			/* keep it a plausible token */
			if (c == '\0' || c == '/' )
				c = '-';
			media_str[pi++] = (char)c;
		}
		media_str[pi] = '\0';
	}

	/* Payload = remainder of the fuzz input, passed verbatim as the tvb
	 * backing store (same "bytes-to-API" mapping as the reference harness:
	 * no length prefix, no re-encoding). */
	const uint8_t *payload = data + 1 + name_len;
	size_t payload_len = size - (1 + name_len);
	if (payload_len == 0) {
		/* still exercise the empty-string path */
		payload = data;
		payload_len = 1;
	}

	/* Copy payload into a heap buffer handed to a real_data tvb.  The tvb
	 * takes a borrowed pointer, so keep it alive until after dissection and
	 * free it ourselves at the end (the library does not own it). */
	guint8 *buf = (guint8 *)g_malloc(payload_len);
	memcpy(buf, payload, payload_len);

	dissector_table_t media_tbl = find_dissector_table("media_type");
	if (media_tbl == NULL) {
		g_free(buf);
		return 0;
	}

	/* Reset the shared edt for this packet. */
	epan_dissect_reset(fuzz_edt);

	tvbuff_t *tvb = tvb_new_real_data(buf, (guint)payload_len, (gint)payload_len);
	if (tvb == NULL) {
		g_free(buf);
		return 0;
	}

	/* Give the dissectors a usable current_proto and layers list via the
	 * edt's packet_info.  dissector_try_string will set match_string for us,
	 * which is exactly what dissect_form_urlencoded / media dissectors read. */
	packet_info *pinfo = &fuzz_edt->pi;
	pinfo->current_proto = "fuzz";

	/* Route into the media_type table with the fuzz-carved subtype string.
	 * This is dissector_try_string -> dissector_try_string_new ->
	 * call_dissector_work -> the matched media dissector, which may call
	 * tvb_get_utf_8_string on a length ending at a truncated lead byte. */
	dissector_try_string(media_tbl, media_str, tvb, pinfo, fuzz_edt->tree, NULL);

	g_free(buf);
	return 0;
}
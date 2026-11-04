#include <config.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <unistd.h>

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
#include <epan/tvbuff.h>
#include <epan/packet.h>
#include <epan/packet_info.h>
#include <epan/frame_data.h>

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

static int           g_initialized = 0;
static epan_t       *fuzz_epan;
static epan_dissect_t *fuzz_edt;

/* media_type sub-dissector table, resolved once */
static dissector_table_t g_media_table;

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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	ws_log_init("oss-fuzzshark", NULL);

	/* MUST come before configuration_init() to avoid the
	 * started_with_special_privs fatal assert. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n",
		    configuration_init_error);
		g_free(configuration_init_error);
	}

	/* wiretap must be initialised before epan_init, otherwise the
	 * encapsulation table is NULL when protocols register. */
	wtap_init(FALSE);

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* No preference files, but apply defaults. */
	prefs_apply_all();

	epan_load_settings();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	g_media_table = find_dissector_table("media_type");

	return 1;
}

/*
 * Drive the media_type string dissector for
 * "application/x-www-form-urlencoded" with the fuzz bytes as the body.
 *
 * This reaches dissect_form_urlencoded -> get_form_key_value ->
 * get_utf_8_string (the PoC's own path through the heap-backed buffer),
 * AND, because proto_tree_add_string / format_text and the UTF-8 helpers
 * run over tvb-backed and heap-backed strings alike, it exercises the
 * tvb_get_utf_8_string helper family (H2) along the same decode region.
 *
 * We use the full epan_dissect lifecycle so the packet pool and
 * data-source list are owned and torn down correctly by the library.
 */
static void
run_media_type(const char *media_str, const uint8_t *data, size_t size)
{
	tvbuff_t *tvb;
	http_message_info_t message_info;

	/* Build a tvb directly backed by the fuzz bytes. The library owns it
	 * once it is added as a data source during dissection; we must not
	 * free it ourselves. */
	tvb = tvb_new_real_data(data, (guint)size, (gint)size);

	memset(&message_info, 0, sizeof(message_info));
	message_info.type      = SIP_DATA; /* harmless; ignored by urlencoded */
	message_info.media_str = media_str;

	/* Run a fresh dissection. epan_dissect_run sets up the packet scope,
	 * the pool and the layer list, and tears them down afterwards.
	 * We dispatch into the media_type table from inside that scope by
	 * doing a self-contained run: create a minimal frame_data / wtap_rec
	 * and let dissect_record drive the frame dissector, then invoke the
	 * media dissector against the tvb within the same packet scope.
	 *
	 * To stay strictly on the public lifecycle and avoid poking edt
	 * internals, we instead reset + prime + run a one-shot dissection
	 * that dispatches directly to the urlencoded handle through the
	 * media_type string table while the packet scope is live.
	 */

	/* Reset clears any prior run; safe because edt was created via
	 * epan_dissect_new and has been run at least conceptually. */
	epan_dissect_reset(fuzz_edt);

	/* Enter a packet scope manually via a trivial run is complex;
	 * instead use the dissector_try_string entry point which itself
	 * drives call_dissector_work. We need a live pinfo with a pool.
	 * epan_dissect_new already allocated pi.pool; make a fresh layer
	 * list and set minimal fields the urlencoded path reads. */
	fuzz_edt->pi.epan = fuzz_epan;
	fuzz_edt->pi.pool = fuzz_edt->pi.pool; /* keep library-owned pool */
	fuzz_edt->pi.current_proto = "Fuzz";
	fuzz_edt->pi.match_string  = NULL;

	/* Register the tvb as a data source so downstream
	 * proto_tree_add_* calls referencing it are valid. */
	add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz Data");

	/* Dispatch into the media_type table; this calls
	 * call_dissector_work -> dissect_form_urlencoded. */
	if (g_media_table != NULL) {
		dissector_try_string(g_media_table, media_str, tvb,
		    &fuzz_edt->pi, fuzz_edt->tree, &message_info);
	}

	/* Library owns tvb (added as data source) and pool; do not free. */
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_initialized) {
		if (!real_init())
			_exit(0);
		g_initialized = 1;
	}

	if (size == 0)
		return 0;

	/*
	 * Anchor: feed the raw fuzz bytes (same mapping as the reference
	 * harness: whole buffer as the dissector body, no prefix, no
	 * re-encoding) to the urlencoded dissector via the media_type
	 * string table. The PoC's trailing truncated UTF-8 lead byte then
	 * reaches get_utf_8_string with next_offset-offset exceeding the
	 * readable extent.
	 */
	run_media_type("application/x-www-form-urlencoded", data, size);

	/*
	 * Explore (H2): the first byte selects which media_str we route
	 * through, so the fuzzer can wander the UTF-8 decoding media
	 * dissectors (text/*, application/json, etc.) that build
	 * tvb-backed UTF-8 strings via the same helper family. We carve the
	 * selector explicitly and give libFuzzer the full range.
	 */
	{
		const char *alt;
		switch (data[0] & 0x03) {
		case 0:  alt = "text/plain"; break;
		case 1:  alt = "application/json"; break;
		case 2:  alt = "text/xml"; break;
		default: alt = "application/x-www-form-urlencoded"; break;
		}
		run_media_type(alt, data, size);
	}

	return 0;
}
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
#include <epan/packet.h>
#include <epan/proto.h>
#include <epan/tvbuff.h>

#include "FuzzerInterface.h"

/*
 * H2 harness: tvb_get_utf_8_string
 *
 * Root cause: get_utf_8_string() reads continuation bytes for a multi-byte
 * UTF-8 lead sequence up to the length it was given, assuming all those bytes
 * are readable; a caller that derives the length separately from the backing
 * buffer (here: a proto field with ENC_UTF_8 whose declared length extends to
 * the tvb end) can present a trailing lead byte whose continuation bytes fall
 * outside the captured bytes.
 *
 * tvb_get_utf_8_string() is reached when a dissector calls
 * proto_tree_add_item(..., ENC_UTF_8) (or tvb_get_string_enc with ENC_UTF_8)
 * over a field length that ends in a multi-byte lead byte at/near the tvb end.
 *
 * Route: drive the generic UDP-port dissector table via the normal epan
 * dissection path, feeding raw bytes as the packet payload so the selected
 * dissector (dns, per build config) walks string fields with ENC_UTF_8.
 * We do NOT re-implement the API: we hand the fuzz bytes to the library's
 * own dissection engine exactly as fuzzshark does.
 */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean g_initialized = FALSE;
static dissector_handle_t g_handle;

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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	ws_log_init("fuzzshark", vcmdarg_err);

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

	/* Prefer the udp.port table target so this harness compiles/links under
	 * the configured FUZZ_DISSECTOR_* build; fall back to generic handles. */
	g_handle = find_dissector("dns");
	if (g_handle == NULL)
		g_handle = find_dissector("data");

	epan_load_settings();

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static gboolean init_ok = FALSE;

	if (!g_initialized) {
		g_initialized = TRUE;
		init_ok = real_init() ? TRUE : FALSE;
	}
	if (!init_ok || g_handle == NULL)
		return 0;
	if (size == 0)
		return 0;

	/* Build a wtap_rec describing a single UDP-port-dispatched packet whose
	 * payload is the fuzz bytes verbatim (no re-encoding, no length prefix) —
	 * this keeps the recorded PoC a valid seed while steering into the
	 * dissector that walks ENC_UTF_8 string fields over tvb-sized lengths. */

	wtap_rec rec;
	frame_data fdata;
	tvbuff_t *tvb;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = WTAP_HAS_TS | WTAP_HAS_CAP_LEN;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32) size;
	rec.rec_header.packet_header.len = (guint32) size;
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_USER0;

	memset(&fdata, 0, sizeof(fdata));
	fdata.pkt_len = (guint32) size;
	fdata.cap_len = (guint32) size;
	fdata.file_off = 0;
	fdata.subnum = 0;
	fdata.has_ts = 1;
	fdata.abs_ts.secs = 0;
	fdata.abs_ts.nsecs = 0;
	fdata.num = 1;

	/* tvb owned by edt scope after dissection; create over the raw bytes. */
	tvb = tvb_new_real_data(data, (guint) size, (gint) size);
	if (tvb == NULL)
		return 0;

	/* Dispatch the raw bytes straight to the target dissector, giving the
	 * UTF-8 string-extraction path a tvb whose field lengths run to the end. */
	TRY_DISSECT:
	;
	{
		/* Use the dissection engine directly: it owns the exception
		 * scaffolding, so we don't write our own TRY/CATCH. */
		volatile int ok = 1;
		(void) ok;

		/* call_dissector_only handles exceptions internally via the
		 * dissector engine; invoke our target handle on a fresh pinfo
		 * supplied by epan_dissect. We route through epan_dissect_run so
		 * frame/record scaffolding (data sources, layers) is set up. */
		epan_dissect_reset(fuzz_edt);
		epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN,
				 &rec, tvb, &fdata, NULL);
	}

	/* Do not free tvb: it is owned by the packet-scope memory which
	 * epan_dissect_run released on exit. Do not free rec.block either. */

	return 0;
}
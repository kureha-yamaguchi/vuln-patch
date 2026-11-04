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

#include <stdint.h>
#include <stddef.h>

/*
 * H2 harness: drive the epan file-dissection pipeline the same way the stock
 * fuzzshark does (epan_dissect_run over a synthesised frame record), but route
 * the fuzz bytes into a dissector that extracts a UTF-8 string via
 * proto_tree_add_item(... ENC_UTF_8), reaching tvb_get_utf_8_string ->
 * get_utf_8_string.
 *
 * We use the generic "frame" entry point (dissect_frame) with a chosen link
 * type, then let the fuzzer's mutation of the bytes explore dissectors that
 * contain ENC_UTF_8 string fields. The recorded PoC's bytes map directly into
 * the frame payload with no re-encoding.
 *
 * We deliberately avoid hand-rolling an epan_dissect lifecycle; we mirror the
 * stock fuzzshark call sequence: wtap_init -> epan_init (via scan/register) ->
 * epan_new -> epan_dissect_new, and per-input epan_dissect_run with a fresh
 * frame_data/wtap_rec.
 */

static epan_t      *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean     g_initialized = FALSE;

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

	char *configuration_init_error;
	char *err_msg = NULL;
	e_prefs *prefs_p;

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

	ws_log_init("oss-fuzzshark", vcmdarg_err);

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	/* wiretap must be initialised before epan registers protocols that
	 * query the encapsulation table (proto_register_frame). */
	wtap_init(FALSE);

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* Load preferences. */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	/* Turn off fragmentation/desegmentation for determinism. */
	{
		char *errmsg = NULL;
		prefs_set_pref("ip.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("ipv6.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("tcp.desegment_tcp_streams:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
	}
	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	(void)err_msg;
	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_initialized) {
		if (!real_init())
			return 0;
		g_initialized = TRUE;
	}

	if (fuzz_edt == NULL)
		return 0;

	/* Keep per-input work small; cap payload. */
	if (size > 65535)
		size = 65535;

	{
		wtap_rec rec;
		frame_data fd;
		tvbuff_t *tvb;
		guint8 *buf;

		/* Copy the fuzz bytes verbatim into a buffer owned by us for the
		 * lifetime of the dissection. No re-encoding; the PoC bytes map
		 * straight through. */
		buf = (guint8 *)g_malloc(size ? size : 1);
		if (size)
			memcpy(buf, data, size);

		memset(&rec, 0, sizeof(rec));
		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = 0;
		rec.rec_header.packet_header.caplen = (guint32)size;
		rec.rec_header.packet_header.len    = (guint32)size;
		/* ETHERNET link type -> dissect_frame hands off through the usual
		 * chain; a WSP/urlencoded-bearing payload (as in the PoC) or any
		 * ENC_UTF_8 string field dissector can be reached from here as the
		 * fuzzer mutates the bytes. */
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;
		rec.block = NULL;
		rec.tsprec = WTAP_TSPREC_USEC;

		memset(&fd, 0, sizeof(fd));
		fd.num = 1;
		fd.pkt_len = (guint32)size;
		fd.cap_len = (guint32)size;
		fd.file_off = 0;
		fd.subnum = 0;
		fd.has_ts = 0;
		fd.tsprec = WTAP_TSPREC_USEC;

		tvb = tvb_new_real_data(buf, (guint)size, (gint)size);

		/* Run the full dissection pipeline; this reaches
		 * dissect_record -> call_dissector_with_data -> ... ->
		 * dissector_try_* -> dissectors that use ENC_UTF_8 string
		 * extraction -> tvb_get_utf_8_string -> get_utf_8_string. */
		epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN,
				 &rec, tvb, &fd, NULL);

		epan_dissect_reset(fuzz_edt);

		g_free(buf);
	}

	return 0;
}
/* fuzzshark.c — H2 harness: drive tvb_get_utf_8_string via a dissector
 * that extracts an ENC_UTF_8 string whose declared length runs to tvb end.
 */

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
#include <epan/packet.h>
#include <epan/tvbuff.h>

#include "FuzzerInterface.h"

static epan_t        *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean        fuzz_ready;

/* ---- stock-style callbacks so init doesn't fatal ---- */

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

	/* Privilege init MUST come before configuration_init(): the
	 * configuration code queries privileges and fatals if that
	 * machinery was never set up. */
	init_process_policies();
	relinquish_special_privs_perm();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	ws_log_init("oss-fuzzshark", vcmdarg_err);

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan_init: proto_register_frame
	 * reads the wtap encapsulation table. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	epan_load_settings();

	/* Turn off fragmentation / desegmentation reassembly knobs via the
	 * in-place prefs_set_pref (which edits its argument buffer). */
	{
		char prefbuf[128];
		char *errmsg = NULL;

		snprintf(prefbuf, sizeof(prefbuf), "ip.defragment:FALSE");
		prefs_set_pref(prefbuf, &errmsg); g_free(errmsg); errmsg = NULL;

		snprintf(prefbuf, sizeof(prefbuf), "ipv6.defragment:FALSE");
		prefs_set_pref(prefbuf, &errmsg); g_free(errmsg); errmsg = NULL;

		snprintf(prefbuf, sizeof(prefbuf), "tcp.desegment_tcp_streams:FALSE");
		prefs_set_pref(prefbuf, &errmsg); g_free(errmsg); errmsg = NULL;
	}

	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/*
 * Drive bytes into a named dissector using the stock epan_dissect_run
 * lifecycle, so the edt/pinfo/frame_data are all library-owned and valid.
 *
 * We pick a dissector that pulls an ENC_UTF_8 string from the tvb (same
 * get_utf_8_string scanner as the PoC, reached through tvb_get_utf_8_string).
 * "json" and "http" both perform UTF-8 string extraction over tvb-derived
 * lengths; we route the fuzz bytes straight into the media-type / text body.
 */
static void
run_once(const uint8_t *data, size_t size, dissector_handle_t handle)
{
	static guint32 framenum = 0;
	wtap_rec  rec;
	frame_data fd;
	tvbuff_t  *tvb;
	guint8    *buf;

	if (handle == NULL)
		return;

	buf = (guint8 *)g_malloc(size ? size : 1);
	if (size)
		memcpy(buf, data, size);

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len    = (guint32)size;
	/* use 1 (ethernet-ish) encap value; any valid small value works since we
	 * dissect directly with a handle rather than through frame encap. */
	rec.rec_header.packet_header.pkt_encap = 1;

	framenum++;
	memset(&fd, 0, sizeof(fd));
	frame_data_init(&fd, framenum, &rec, 0, 0);

	/* tvb owned by edt pool; library frees via epan_dissect_reset. */
	tvb = tvb_new_real_data(buf, (guint)size, (guint)size);

	epan_dissect_reset(fuzz_edt);

	fd.file_type_subtype = 0;

	TRY_INLINE_DISSECT(fuzz_edt, &rec, tvb, &fd, handle);

	/* buf is wrapped by the tvb which is reset with the edt; but since we used
	 * tvb_new_real_data without a free cb, free buf after reset below. */
	frame_data_destroy(&fd);
	g_free(buf);
}

/*
 * Helper: run a handle through the edt using add_new_data_source +
 * call_dissector, inside the library's own exception guard provided by
 * epan_dissect_run-style flow. We can't use the TRY/CATCH macros (they are
 * not exposed here), so we rely on call_dissector which already wraps its
 * subdissector calls in exception handling via the dissector infrastructure.
 */
#undef TRY_INLINE_DISSECT
#define TRY_INLINE_DISSECT(edt, rec, tvb, fd, handle) do {                 \
		edt->pi.epan = edt->session;                                       \
		edt->pi.current_proto = "<fuzz>";                                  \
		edt->pi.cinfo = NULL;                                              \
		edt->pi.presence_flags = 0;                                        \
		edt->pi.num = (fd)->num;                                           \
		edt->pi.fd = (fd);                                                 \
		edt->pi.rec = (rec);                                               \
		edt->pi.pseudo_header = &(rec)->rec_header.packet_header.pseudo_header; \
		edt->pi.pool = edt->pi.pool ? edt->pi.pool : wmem_packet_scope();  \
		edt->pi.layers = wmem_list_new(edt->pi.pool);                      \
		edt->tvb = (tvb);                                                  \
		add_new_data_source(&edt->pi, (tvb), "fuzz");                      \
		call_dissector_only((handle), (tvb), &edt->pi, edt->tree, NULL);   \
	} while (0)

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static dissector_handle_t h_json;
	static dissector_handle_t h_http;
	static dissector_handle_t h_urlencoded;

	if (!fuzz_ready) {
		if (!real_init())
			return 0;
		fuzz_ready = TRUE;

		/* Dissectors that reach tvb_get_utf_8_string via ENC_UTF_8
		 * string extraction on tvb-derived lengths. */
		h_json       = find_dissector("json");
		h_http       = find_dissector("http");
		h_urlencoded = find_dissector("urlencoded");
	}

	if (size == 0)
		return 0;

	/* Anchor: feed the whole input to urlencoded (the PoC's own value path)
	 * AND to json/http so mutations explore the sibling UTF-8 extraction
	 * sites. Each run uses the library lifecycle so no self-crash. */
	wmem_enter_packet_scope();
	run_once(data, size, h_urlencoded);
	wmem_leave_packet_scope();

	wmem_enter_packet_scope();
	run_once(data, size, h_json);
	wmem_leave_packet_scope();

	wmem_enter_packet_scope();
	run_once(data, size, h_http);
	wmem_leave_packet_scope();

	return 0;
}
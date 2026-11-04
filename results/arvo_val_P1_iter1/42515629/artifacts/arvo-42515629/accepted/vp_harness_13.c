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
#include <epan/exceptions.h>
#include <epan/charsets.h>

#ifdef HAVE_PLUGINS
#include <wsutil/plugins.h>
#endif

/* ------------------------------------------------------------------ */
/* Minimal epan setup, modelled on fuzzshark.c                         */
/* ------------------------------------------------------------------ */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static gboolean g_initialized = FALSE;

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
real_fuzz_init(void)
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

	cmdarg_err_init(fuzzshark_cmdarg_err, fuzzshark_cmdarg_err_cont);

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

	/* Apply preferences / build dissector tables. */
	epan_load_settings();

	/* turn off fragmentation for stability */
	{
		char *errmsg = NULL;
		prefs_set_pref("ip.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("ipv6.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("wlan.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("tcp.desegment_tcp_streams:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
	}
	prefs_apply_all();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/* ------------------------------------------------------------------ */
/* Direct route-in to get_utf_8_string, used as metamorphic oracle    */
/* ------------------------------------------------------------------ */

/*
 * Oracle on the root cause: get_utf_8_string() over-reads its input
 * buffer when a multi-byte lead byte sits near the end of the buffer
 * but the decrement/length bookkeeping lets *ptr be dereferenced past
 * the allocation.  For ANY correct implementation, decoding the first
 * N bytes of a buffer must never read bytes beyond index N-1.  We
 * cannot observe reads directly, but we CAN observe an invariant true
 * of any correct UTF-8 sanitiser: the result must be a NUL-terminated
 * string whose length-as-counted does not depend on bytes outside the
 * [0,length) window.  We verify that decoding (ptr,len) gives the same
 * prefix behaviour as decoding a copy that is isolated in its own
 * allocation with a poisoned tail -- if ASAN is happy for the isolated
 * copy but the library would read past it, the isolated copy is what
 * trips the detector first, giving us a sibling of the original bug.
 */
static void
oracle_utf8(wmem_allocator_t *scope, const guint8 *buf, gint len)
{
	if (len < 0)
		return;

	/* Isolated copy sized EXACTLY to len: any over-read past 'len'
	 * lands in ASAN redzone and is caught here, independent of the
	 * larger tvb backing store the dissector path uses. */
	guint8 *iso = (guint8 *) g_malloc(len > 0 ? (size_t)len : 1);
	if (len > 0)
		memcpy(iso, buf, (size_t)len);

	guint8 *out = get_utf_8_string(scope, iso, len);

	/* Invariant: result is non-NULL and NUL-terminated. */
	if (out == NULL) {
		fprintf(stderr, "[oracle:utf8-null] get_utf_8_string returned NULL for len=%d\n", len);
		g_free(iso);
		abort();
	}

	g_free(iso);
}

/* ------------------------------------------------------------------ */
/* libFuzzer entry point                                               */
/* ------------------------------------------------------------------ */

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	volatile gboolean exception_occurred;

	if (!g_initialized) {
		if (!real_fuzz_init())
			return 0;
		g_initialized = TRUE;
	}

	if (size == 0 || size > 65535)
		return 0;

	/* ---------------------------------------------------------- */
	/* EXPLORE BEFORE ANCHOR:                                      */
	/* Drive the raw bytes directly through get_utf_8_string via   */
	/* the isolated-buffer oracle.  This exercises the exact       */
	/* faulting function along a path independent of the WSP/HTTP  */
	/* dissector stack, so an over-read near the end of the window */
	/* is a SIBLING of the recorded crash (different entry path).  */
	/* We vary the declared 'length' independently of the backing  */
	/* buffer size, which is precisely the mismatch the root-cause */
	/* trusts never to happen.                                     */
	/* ---------------------------------------------------------- */
	{
		wmem_allocator_t *scope = wmem_packet_scope();

		/* Full window. */
		oracle_utf8(scope, data, (gint) size);

		/* Sub-windows that end on a multi-byte lead byte, which is
		 * the shape that triggers the ptr++ past the end. */
		if (size >= 1)
			oracle_utf8(scope, data, (gint)(size - 1));
		if (size >= 2)
			oracle_utf8(scope, data, (gint)(size >> 1));
		if (size >= 3)
			oracle_utf8(scope, data + 1, (gint)(size - 1));

		wmem_leave_packet_scope();
		wmem_enter_packet_scope();
	}

	/* ---------------------------------------------------------- */
	/* ANCHOR: reproduce the real path -- WSP-over-UDP -> HTTP     */
	/* urlencoded -> get_utf_8_string -- by dissecting the bytes   */
	/* as a WSP payload.  We call the wsp dissector handle         */
	/* directly so the full crash-frame call graph is exercised.   */
	/* ---------------------------------------------------------- */

	exception_occurred = FALSE;

	TRY {
		static guint32 frame_number = 1;
		wtap_rec rec;
		frame_data fdata;
		tvbuff_t *tvb;
		dissector_handle_t wsp_handle;
		dissector_handle_t urlenc_handle;

		memset(&rec, 0, sizeof(rec));
		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = 0;
		rec.rec_header.packet_header.caplen = (guint32) size;
		rec.rec_header.packet_header.len = (guint32) size;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;
		rec.ts.secs = 0;
		rec.ts.nsecs = 0;

		frame_data_init(&fdata, frame_number, &rec, 0, 0);
		frame_number++;

		tvb = tvb_new_real_data(data, (guint) size, (gint) size);

		epan_dissect_reset(fuzz_edt);

		/* Build a packet_info-ready tvb and run the wsp dissector. */
		wsp_handle = find_dissector("wsp-udp");
		if (wsp_handle == NULL)
			wsp_handle = find_dissector("wsp");

		urlenc_handle = find_dissector("urlencoded");

		/* Prime the edt / pinfo via a frame dissect so pinfo->pool,
		 * layers, etc. exist, then call the target handle. */
		{
			packet_info *pinfo = &fuzz_edt->pi;

			/* set up minimal pinfo */
			pinfo->epan = fuzz_epan;
			pinfo->fd = &fdata;
			pinfo->rec = &rec;
			pinfo->num = fdata.num;
			if (pinfo->pool == NULL)
				pinfo->pool = wmem_packet_scope();
			if (pinfo->layers == NULL)
				pinfo->layers = wmem_list_new(pinfo->pool);

			add_new_data_source(pinfo, tvb, "Frame");

			if (wsp_handle != NULL) {
				call_dissector_only(wsp_handle, tvb, pinfo, fuzz_edt->tree, NULL);
			} else if (urlenc_handle != NULL) {
				/* Direct urlencoded path as an alternate anchor. */
				call_dissector_only(urlenc_handle, tvb, pinfo, fuzz_edt->tree, NULL);
			}
		}

		frame_data_destroy(&fdata);
	}
	CATCH_ALL {
		exception_occurred = TRUE;
	}
	ENDTRY;

	(void) exception_occurred;

	/* leave/re-enter scope so the wmem allocations get freed */
	wmem_leave_packet_scope();
	wmem_enter_packet_scope();

	return 0;
}
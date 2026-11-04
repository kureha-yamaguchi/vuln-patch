#include <config.h>

#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>
#include <stdint.h>
#include <stddef.h>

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

static int            g_inited = 0;
static epan_t        *g_epan   = NULL;
static epan_dissect_t *g_edt   = NULL;

static dissector_table_t g_wsp_fromudp_table = NULL; /* "wtap_encap" style not used; see below */
static dissector_handle_t g_wsp_handle = NULL;

static const nstime_t *
fuzz_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
fuzz_epan_new(void)
{
	static const struct packet_provider_funcs funcs = {
		fuzz_get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
}

static void
fuzz_cmdarg_err(const char *fmt, va_list ap)
{
	fprintf(stderr, "oss-fuzzshark: ");
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
}

static void
fuzz_cmdarg_err_cont(const char *fmt, va_list ap)
{
	vfprintf(stderr, fmt, ap);
	fprintf(stderr, "\n");
}

static int
do_init(void)
{
	static const struct report_message_routines report_routines = {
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

	ws_log_init("oss-fuzzshark", fuzz_cmdarg_err);

	cmdarg_err_init(fuzz_cmdarg_err, fuzz_cmdarg_err_cont);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_process_policies();

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	init_report_message("oss-fuzzshark", &report_routines);

	prefs_p = epan_load_settings();
	(void)prefs_p;

	/* Disable reassembly to keep single-packet dissection simple. */
	prefs_apply_all();

	/* Find the WSP dissector handle - this is the entry that, in the
	 * original crash, was reached via the WSP UDP content-type table
	 * and in turn hands off to the urlencoded dissector. */
	g_wsp_handle = find_dissector("wsp");
	g_wsp_table = NULL;

	return 1;
}

/* We locate the WSP content-type -> dissector table so we can invoke
 * dissector_try_uint_new / dissector_try_string against it. The WSP
 * dissector itself registers for UDP ports; the simplest robust route
 * that still passes through dissector_try_uint is to invoke the WSP
 * handle via the "wtap_encap"/uint path used internally. Instead we
 * directly drive the WSP handle and let it call into the urlencoded
 * table via dissector_try_string, which is what the crash stack shows. */

dissector_table_t g_wsp_table;

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	tvbuff_t *tvb;
	volatile guint8 *decoded1 = NULL;
	volatile guint8 *decoded2 = NULL;

	if (!g_inited) {
		if (!do_init())
			return 0;
		g_inited = 1;
	}

	if (size == 0 || size > 65535)
		return 0;

	if (g_epan == NULL) {
		g_epan = fuzz_epan_new();
		if (g_epan == NULL)
			return 0;
	}

	if (g_edt == NULL) {
		g_edt = epan_dissect_new(g_epan, TRUE, TRUE);
		if (g_edt == NULL)
			return 0;
	} else {
		epan_dissect_reset(g_edt);
	}

	/* Build a tvb carrying the raw fuzzed bytes, exactly as the PoC
	 * provides them (no re-encoding, no length prefix). */
	tvb = tvb_new_real_data(data, (guint)size, (gint)size);
	if (tvb == NULL)
		return 0;

	add_new_data_source(&g_edt->pi, tvb, "Fuzz Data");

	/* --- NEW ROUTE ---
	 * Enter the region via the uint dissector-table API that no accepted
	 * harness exercises. The WSP dissector registers in the UDP port
	 * dissector table; invoking dissector_try_uint on that table reaches
	 * dissector_try_uint_new -> call_dissector_work -> dissect_wsp_common
	 * which, for the right content type, calls dissector_try_string into
	 * the urlencoded dissector -> get_utf_8_string (the crash site). */
	{
		dissector_table_t udp_table = find_dissector_table("udp.port");
		if (udp_table != NULL) {
			guint32 port;
			/* WSP connectionless uses UDP ports 9200-9203; drive a
			 * couple of candidate ports so the fuzzer can steer. */
			static const guint32 wsp_ports[] = { 9200, 9201, 9202, 9203, 2948 };
			size_t i;
			for (i = 0; i < sizeof(wsp_ports)/sizeof(wsp_ports[0]); i++) {
				port = wsp_ports[i];
				/* Each call re-enters the dissection of the same
				 * bytes through a distinct port registration. */
				dissector_try_uint(udp_table, port, tvb,
				                   &g_edt->pi, g_edt->tree);
			}
		}
	}

	/* --- ANCHOR ---
	 * Also drive directly through the WSP handle so the recorded PoC,
	 * which was shaped for the WSP->urlencoded path, reproduces the
	 * original get_utf_8_string overflow if the fix is incomplete. */
	if (g_wsp_handle != NULL) {
		call_dissector(g_wsp_handle, tvb, &g_edt->pi, g_edt->tree);
	}

	/* --- Metamorphic / oracle on get_utf_8_string length handling ---
	 * get_utf_8_string must never read past 'length' bytes of 'ptr'.
	 * We call it directly on the fuzzed buffer with the declared length,
	 * then with a copy that is exactly 'length' bytes wide (no trailing
	 * slack) to surface any over-read the sanitizer would catch. The
	 * two decodings of identical bytes must produce identical content. */
	{
		gint len = (gint)size;
		guint8 *tight = (guint8 *)g_malloc((gsize)size);
		if (tight != NULL) {
			memcpy(tight, data, size);

			decoded1 = (volatile guint8 *)
				get_utf_8_string(NULL, data, len);
			decoded2 = (volatile guint8 *)
				get_utf_8_string(NULL, tight, len);

			if (decoded1 != NULL && decoded2 != NULL) {
				if (strcmp((const char *)decoded1,
				           (const char *)decoded2) != 0) {
					fprintf(stderr,
						"[oracle:utf8_buffer_dependent] "
						"get_utf_8_string output depends on "
						"buffer backing, not just content/length\n");
					abort();
				}
			}

			g_free((void *)decoded1);
			g_free((void *)decoded2);
			g_free(tight);
		}
	}

	tvb_free(tvb);

	return 0;
}
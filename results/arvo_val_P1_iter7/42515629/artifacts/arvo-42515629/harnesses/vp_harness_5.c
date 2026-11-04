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

#include <wsutil/plugins.h>

#include "FuzzerInterface.h"

/* ---- minimal init, mirroring the reference harness ordering ---- */

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int initialized = 0;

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

static void
fuzz_prefs_apply(void)
{
	prefs_apply_all();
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

	/* IMPORTANT: this must come before configuration_init() so the
	 * "started with special privileges" fatal assert is not fired. */
	init_process_policies();
	relinquish_special_privs_perm();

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

	/* Load preferences. */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	fuzz_prefs_apply();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/*
 * Build a wtap_rec / frame_data pair and drive epan_dissect_run with the
 * fuzz bytes as the packet payload, selecting an encapsulation that routes
 * into the WSP -> media_type -> urlencoded chain (and sibling UTF-8 string
 * paths via tvb_get_utf_8_string).  Preserve the reference harness mapping:
 * the entire (data,size) buffer becomes the packet payload, unmodified.
 */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static wtap_rec rec;
	static gboolean rec_inited = FALSE;

	if (!initialized) {
		if (!real_init()) {
			/* Do not abort on our own: just bail. */
			return 0;
		}
		initialized = 1;
	}

	if (size == 0)
		return 0;
	if (size > 65535)
		size = 65535;

	/* Find a dissector that reaches the WSP stack from UDP; the PoC is a
	 * WSP-over-UDP payload.  We dissect the raw bytes with the "wtap_encap"
	 * dissector table using WTAP_ENCAP_USER0 is unreliable; instead use the
	 * WSP dissector reachable via the standard frame chain by setting the
	 * pkt_encap to the WSP-from-UDP path.  We select the generic
	 * WTAP_ENCAP_WFLEET? No -- route via the wsp handle directly. */

	dissector_handle_t wsp_handle = find_dissector("wsp-udp");
	if (wsp_handle == NULL)
		wsp_handle = find_dissector("wsp");
	if (wsp_handle == NULL)
		return 0;

	/* Build a tvb from the fuzz bytes (library owns nothing permanent). */
	{
		frame_data fdlocal;
		tvbuff_t *tvb;
		guint8 *buf;

		if (!rec_inited) {
			wtap_rec_init(&rec);
			rec_inited = TRUE;
		}

		memset(&fdlocal, 0, sizeof(fdlocal));

		rec.rec_type = REC_TYPE_PACKET;
		rec.presence_flags = 0;
		rec.ts.secs = 0;
		rec.ts.nsecs = 0;
		rec.rec_header.packet_header.caplen = (guint32)size;
		rec.rec_header.packet_header.len = (guint32)size;
		rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_ETHERNET;

		fdlocal.num = 1;
		fdlocal.pkt_len = (guint32)size;
		fdlocal.cap_len = (guint32)size;
		fdlocal.file_off = 0;
		fdlocal.subnum = 0;
		fdlocal.has_ts = 0;

		/* Copy the fuzz bytes verbatim into a buffer the tvb can wrap. */
		buf = (guint8 *)g_malloc(size ? size : 1);
		memcpy(buf, data, size);

		tvb = tvb_new_real_data(buf, (guint)size, (gint)size);

		/* Run the WSP dissector directly on these bytes, exactly as the
		 * PoC payload would be delivered from UDP.  This reaches
		 * dissect_wsp_common -> dissector_try_string (media_type) ->
		 * urlencoded -> get_utf_8_string, and sibling paths that use
		 * tvb_get_utf_8_string on packet-controlled lengths. */
		epan_dissect_reset(fuzz_edt);

		{
			/* Set up pinfo minimally through epan_dissect by using the
			 * public call_dissector path on the edt's pinfo. */
			packet_info *pinfo = &fuzz_edt->pi;

			/* Initialise the pinfo/pool for this packet. */
			pinfo->epan = fuzz_epan;
			pinfo->num = 1;
			pinfo->fd = &fdlocal;
			pinfo->rec = &rec;
			pinfo->pseudo_header = &rec.rec_header.packet_header.pseudo_header;
			pinfo->pool = fuzz_edt->pi.pool;
			pinfo->layers = wmem_list_new(pinfo->pool);
			pinfo->current_proto = "fuzz";
			pinfo->match_uint = 0;
			pinfo->match_string = NULL;

			add_new_data_source(pinfo, tvb, "Frame");

			TRY {
				call_dissector_only(wsp_handle, tvb, pinfo, fuzz_edt->tree, NULL);
			}
			CATCH_ALL {
				/* Swallow dissector exceptions (bounds errors from
				 * truncated packets) -- those are expected and are not
				 * the ASAN over-read we are hunting. */
			}
			ENDTRY;
		}

		tvb_free(tvb);
		g_free(buf);
	}

	return 0;
}
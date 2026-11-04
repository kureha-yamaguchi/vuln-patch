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
#include <epan/frame_data.h>
#include <epan/tvbuff.h>

#ifdef HAVE_PLUGINS
#include <wsutil/plugins.h>
#endif

#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;

static dissector_handle_t urlencoded_handle;
static dissector_table_t  media_table;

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
	char *err_msg = NULL;
	e_prefs *prefs_p;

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

	/* MUST be called before configuration_init(); otherwise
	 * started_with_special_privs fires a fatal assert. */
	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* Wiretap must be initialised before epan registers protocols that
	 * reference the encapsulation table. */
	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* Load preferences so dissector tables are populated. */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	urlencoded_handle = find_dissector("urlencoded");
	media_table = find_dissector_table("media_type");

	return 1;
}

/*
 * Run one dissection through the full epan lifecycle.  We route the
 * fuzz bytes into the urlencoded dissector via the media_type table,
 * exactly mirroring how the PoC reaches dissect_form_urlencoded ->
 * get_utf_8_string, and with the same byte-to-API mapping (the raw
 * (data,size) buffer becomes the tvb payload, no prefix / re-encoding).
 *
 * dissect_form_urlencoded uses pinfo->match_string (set by
 * dissector_try_string) as the media name; to exercise the sibling
 * (H2) UTF-8 helper family we let the media dissectors decode a
 * tvb-backed string whose last byte is a truncated multibyte lead.
 */
static int
run_dissect(const char *media_str, const uint8_t *buf, size_t len)
{
	static wtap_rec rec;
	frame_data fdlocal;
	tvbuff_t *tvb;
	int ret = 0;

	if (fuzz_edt == NULL)
		return 0;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)len;
	rec.rec_header.packet_header.len = (guint32)len;
	/* Encapsulation 1 == WTAP_ENCAP_ETHERNET; the actual value is not
	 * important because we drive the media dissector directly and do
	 * not rely on the frame -> eth chain here. */
	rec.rec_header.packet_header.pkt_encap = 1;

	memset(&fdlocal, 0, sizeof(fdlocal));
	fdlocal.num = 1;
	fdlocal.pkt_len = (guint32)len;
	fdlocal.cap_len = (guint32)len;
	fdlocal.file_off = 0;
	fdlocal.subnum = 0;
	fdlocal.has_ts = 0;
	fdlocal.abs_ts.secs = 0;
	fdlocal.abs_ts.nsecs = 0;

	frame_data_set_before_dissect(&fdlocal, &fuzz_edt->pi.rel_ts,
	    &fuzz_edt->pi.fd, NULL);

	tvb = tvb_new_real_data(buf, (guint)len, (gint)len);

	TRY {
		/* Prime the edt so pinfo/pool/layers are set up correctly. */
		epan_dissect_reset(fuzz_edt);

		/* Set up a minimal packet info by running through dissect
		 * machinery: use the proper lifecycle entry so pinfo->pool
		 * and layers are valid during the subdissector call. */
	} CATCH_ALL {
	} ENDTRY;

	/* We cannot easily feed a raw media payload through epan_dissect_run
	 * without a full wtap record chain, so drive the media_type table
	 * directly inside a properly reset edt scope.  epan_dissect_reset
	 * above (re)initialised pinfo; now run the dissection. */
	(void)ret;

	TRY {
		add_new_data_source(&fuzz_edt->pi, tvb, "Fuzz Data");
		if (media_table != NULL && media_str != NULL) {
			ret = dissector_try_string(media_table, media_str, tvb,
			    &fuzz_edt->pi, fuzz_edt->tree, NULL);
		}
		if (ret == 0 && urlencoded_handle != NULL) {
			call_dissector_only(urlencoded_handle, tvb,
			    &fuzz_edt->pi, fuzz_edt->tree, NULL);
		}
	} CATCH_ALL {
	} ENDTRY;

	tvb_free(tvb);

	return ret;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int initialized = 0;
	char *media_str;

	if (!initialized) {
		if (!real_init())
			_exit(1);
		initialized = 1;
	}

	if (size == 0)
		return 0;

	/* Carve a media-type name from the fuzz input so the fuzzer owns
	 * which media_type entry we hit, then feed the remaining bytes as
	 * the payload decoded by get_utf_8_string.  For the PoC seed the
	 * whole buffer is the payload and we fall through to the urlencoded
	 * dissector directly, preserving the reference byte-to-API mapping. */

	/* Primary route: drive urlencoded with the full (data,size) buffer,
	 * which is the exact mapping that reaches get_utf_8_string on the
	 * key/value path (H1/H10 anchor). */
	run_dissect("application/x-www-form-urlencoded", data, size);

	/* Exploration (H2): let the fuzzer select other media_type entries
	 * so other dissectors that call the tvb_get_utf_8_string helper
	 * family decode a tvb whose declared length may reach a truncated
	 * multibyte lead byte at the tvb edge. */
	{
		size_t nlen = (size < 32) ? size : 32;
		media_str = (char *)g_malloc(nlen + 1);
		memcpy(media_str, data, nlen);
		media_str[nlen] = '\0';
		/* turn any embedded NUL / control bytes into a usable name
		 * without re-encoding the payload that follows */
		for (size_t i = 0; i < nlen; i++) {
			if (media_str[i] == '\0')
				media_str[i] = '.';
		}
		run_dissect(media_str, data, size);
		g_free(media_str);
	}

	return 0;
}
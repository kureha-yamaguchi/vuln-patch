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

/*
 * H2 harness: drive the standard dissection chain so that a tvb-backed
 * UTF-8 string extraction (tvb_get_utf_8_string -> get_utf_8_string) sees a
 * declared length that extends to a multibyte lead byte at the tvb edge.
 *
 * We reuse fuzzshark's bytes->API mapping: the raw (data,size) becomes the
 * packet payload dissected via epan_dissect_run with a chosen encapsulation.
 * The recorded PoC (WSP-over-UDP routing into urlencoded) remains a valid
 * seed because WTAP_ENCAP_WIRESHARK_UPPER_PDU / the UDP chain reaches WSP,
 * and WSP + the media_type table drive numerous ENC_UTF_8 tvb-string calls.
 *
 * The fuzzer owns all the controlling fields (lengths, trailing lead bytes);
 * nothing is clamped to "safe" values.
 */

static epan_t          *fuzz_epan;
static epan_dissect_t  *fuzz_edt;
static int              g_initialized;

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

static int
fuzz_init_once(void)
{
	char   *configuration_init_error;
	char   *err_msg = NULL;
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

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "configuration_init failed: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		fprintf(stderr, "epan_init failed\n");
		return 0;
	}

	/* read prefs so dissector tables are populated */
	prefs_p = epan_load_settings();
	(void)prefs_p;

	fuzz_prefs_apply();

	fuzz_epan = fuzzshark_epan_new();
	fuzz_edt  = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	(void)err_msg;
	return 1;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static int ok;

	if (!g_initialized) {
		g_initialized = 1;
		ok = fuzz_init_once();
	}
	if (!ok)
		return 0;

	if (size == 0)
		return 0;

	/*
	 * Build an in-memory wtap record whose payload is the raw fuzz bytes,
	 * dissected as WSP-over-UDP style traffic. We select an encapsulation
	 * that enters the UDP dissector so the WSP -> media_type -> urlencoded
	 * (and the broader set of ENC_UTF_8 tvb-string extractions) are driven.
	 *
	 * Keep the PoC bytes-to-API mapping: the entire (data,size) range is the
	 * payload, no length prefix, no re-encoding.
	 */
	wtap_rec     rec;
	frame_data   fdlocal;
	tvbuff_t    *tvb;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;

	/*
	 * WTAP_ENCAP_USER0..USER15 land in the "wtap_encap" table through the
	 * frame dissector. To exercise the WSP/UDP path reliably we feed the
	 * bytes as raw IP (the PoC's transport chain reaches WSP via UDP). Use
	 * WTAP_ENCAP_RAW_IP so the fuzzer can shape IP+UDP+WSP from the bytes.
	 */
	rec.rec_header.packet_header.pkt_encap = WTAP_ENCAP_RAW_IP;
	rec.rec_header.packet_header.caplen = (guint32)size;
	rec.rec_header.packet_header.len    = (guint32)size;

	memset(&fdlocal, 0, sizeof(fdlocal));
	fdlocal.num = 1;
	fdlocal.pkt_len = (guint32)size;
	fdlocal.cap_len = (guint32)size;
	fdlocal.file_off = 0;
	fdlocal.subnum = 0;
	fdlocal.has_ts = 0;
	fdlocal.flags.encoding = PACKET_CHAR_ENC_CHAR_ASCII;

	tvb = tvb_new_real_data(data, (guint)size, (gint)size);
	if (tvb == NULL)
		return 0;

	epan_dissect_reset(fuzz_edt);

	TRY {
		epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_PCAP,
		                 &rec, tvb, &fdlocal, NULL);
	}
	CATCH_BOUNDS_AND_DISSECTOR_ERRORS {
		/* Library-level exceptions are not what we are hunting; swallow. */
	}
	ENDTRY;

	/*
	 * Do NOT free the tvb: epan owns it once handed to the dissection.
	 * epan_dissect_reset on the next call cleans up packet scope.
	 */

	return 0;
}
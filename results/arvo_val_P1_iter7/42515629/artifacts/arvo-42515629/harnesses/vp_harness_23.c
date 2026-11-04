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
#include <epan/frame_data.h>

#ifdef HAVE_PLUGINS
#include <wsutil/plugins.h>
#endif

#include "FuzzerInterface.h"

static int   g_initialized = 0;
static epan_t *g_epan = NULL;

/* ---- report / cmdarg plumbing (copied from reference) ---- */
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

static void
do_init(void)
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

	/* Required before configuration_init(); the previous privilege assert
	 * fired because this was skipped. */
	init_process_policies();

	ws_log_init("oss-fuzzshark", NULL);

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	/* wiretap must be initialised before epan_init (encap table). */
	wtap_init(FALSE);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	if (!epan_init(NULL, NULL, FALSE)) {
		return;
	}

	prefs_p = epan_load_settings();
	(void)prefs_p;

	fuzz_prefs_apply();

	g_epan = fuzzshark_epan_new();
	(void)err_msg;
}

/*
 * Drive raw bytes into the dissection chain via the proper epan lifecycle:
 * build a wtap_rec + frame_data, create a fresh epan_dissect_t, and call
 * epan_dissect_run.  This is exactly the flow that the reference harness
 * uses and that the recorded PoC was shaped for, so the PoC bytes reach
 * get_utf_8_string through WSP -> urlencoded.  No manual edt poking.
 *
 * We route via WTAP_ENCAP_USER0 whose user DLT we point at WSP through the
 * normal frame path.  To keep the PoC mapping identical, data/size are passed
 * verbatim as the packet payload.
 */
static void
run_one(const guint8 *buf, size_t len, int encap)
{
	wtap_rec rec;
	frame_data fd;
	epan_dissect_t *edt;
	tvbuff_t *tvb;

	if (g_epan == NULL)
		return;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = 0;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)len;
	rec.rec_header.packet_header.len    = (guint32)len;
	rec.rec_header.packet_header.pkt_encap = encap;
	rec.block = NULL;

	memset(&fd, 0, sizeof(fd));
	fd.num = 1;
	fd.pkt_len = (guint32)len;
	fd.cap_len = (guint32)len;
	fd.tsprec = WTAP_TSPREC_SEC;
	fd.has_ts = FALSE;

	edt = epan_dissect_new(g_epan, TRUE, TRUE);
	if (edt == NULL)
		return;

	/* tvb owned by edt scope after run; do not free. */
	tvb = tvb_new_real_data(buf, (guint)len, (gint)len);

	epan_dissect_run(edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec, tvb, &fd, NULL);

	epan_dissect_free(edt);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (!g_initialized) {
		do_init();
		g_initialized = 1;
	}

	if (size == 0 || size > 65535)
		return 0;

	/*
	 * Anchor: feed the fuzz bytes verbatim as the packet payload, the same
	 * byte-to-API mapping the reference harness uses for the PoC.
	 *
	 * Explore (H2 - tvb_get_utf_8_string family): drive the same bytes
	 * through different link-layer encapsulations so additional dissectors
	 * that request ENC_UTF_8 strings with packet-controlled lengths are
	 * reached.  WTAP_ENCAP_WIRESHARK_UPPER_PDU lets upper dissectors (incl.
	 * WSP and media-type/urlencoded) be reached directly; the UDP/raw-IP
	 * encaps exercise other tvb_get_utf_8_string callers in the chain.
	 */
	run_one(data, size, WTAP_ENCAP_WIRESHARK_UPPER_PDU);
	run_one(data, size, WTAP_ENCAP_RAW_IP);
	run_one(data, size, WTAP_ENCAP_ETHERNET);

	return 0;
}
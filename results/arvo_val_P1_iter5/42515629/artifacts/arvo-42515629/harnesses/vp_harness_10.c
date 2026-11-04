#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>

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
#include <wsutil/plugins.h>
#include "FuzzerInterface.h"

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int g_inited = 0;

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
fuzz_cmdarg_err(const char *msg_format, va_list ap)
{
	fprintf(stderr, "oss-fuzzshark: ");
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static void
fuzz_cmdarg_err_cont(const char *msg_format, va_list ap)
{
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static int
do_init(void)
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

	cmdarg_err_init(fuzz_cmdarg_err, fuzz_cmdarg_err_cont);

	ws_log_init("oss-fuzzshark", vcmdarg_err);

	init_process_policies();

	configuration_init_error = configuration_init(NULL, NULL);
	if (configuration_init_error != NULL) {
		g_free(configuration_init_error);
	}

	init_report_message("oss-fuzzshark", &fuzzshark_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(FALSE);

	if (!epan_init(NULL, NULL, FALSE)) {
		return 0;
	}

	prefs_p = epan_load_settings();
	(void)prefs_p;

	/* Turn off reassembly so each packet is self-contained and the
	 * NUL-terminated string paths see the tvb tail directly. */
	{
		char *errmsg = NULL;
		prefs_set_pref("ip.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("ipv6.defragment:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("tcp.desegment_tcp_streams:FALSE", &errmsg); g_free(errmsg); errmsg = NULL;
		prefs_set_pref("udp.try_heuristic_first:TRUE", &errmsg); g_free(errmsg); errmsg = NULL;
	}
	prefs_apply_all();

	fuzz_epan = fuzz_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, TRUE);

	return 1;
}

/*
 * H6 route: drive raw frame bytes through epan_dissect_run at a fuzzer-chosen
 * link-layer encapsulation.  This opens a NEW route into the region: rather
 * than the WSP/UDP connectionless path the recorded PoC takes, the first
 * carved byte selects the WTAP_ENCAP, letting the fuzzer steer into many
 * dissectors -- including NUL-terminated UTF-8 string paths that call
 * tvb_get_utf_8_stringz -> get_utf_8_string on an unterminated string at the
 * tvb tail.  The remainder of the input is the frame payload, owned by the
 * fuzzer in full, so a lead multi-byte UTF-8 byte can sit against the capture
 * boundary and violate the length assumption in get_utf_8_string.
 */
int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static const int encaps[] = {
		WTAP_ENCAP_ETHERNET,
		WTAP_ENCAP_RAW_IP,
		WTAP_ENCAP_PPP,
		WTAP_ENCAP_SLL,
		WTAP_ENCAP_IEEE_802_11,
		WTAP_ENCAP_USER0,
		WTAP_ENCAP_MTP2,
		WTAP_ENCAP_BLUETOOTH_HCI,
		WTAP_ENCAP_NULL,
		WTAP_ENCAP_USB_LINUX
	};

	wtap_rec rec;
	frame_data fdlocal;
	tvbuff_t *tvb;
	guint8 encap_sel;
	int encap;
	const uint8_t *payload;
	size_t payload_len;

	if (!g_inited) {
		if (!do_init())
			return 0;
		g_inited = 1;
	}

	if (size < 2)
		return 0;

	/* Carve the link-layer encap selector from the first byte -- give the
	 * fuzzer the whole range; invalid values simply map through modulo. */
	encap_sel = data[0];
	encap = encaps[encap_sel % (sizeof(encaps) / sizeof(encaps[0]))];

	payload = data + 1;
	payload_len = size - 1;

	if (payload_len == 0 || payload_len > INT_MAX)
		return 0;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.presence_flags = WTAP_HAS_TS | WTAP_HAS_CAP_LEN;
	rec.ts.secs = 0;
	rec.ts.nsecs = 0;
	rec.rec_header.packet_header.caplen = (guint32)payload_len;
	rec.rec_header.packet_header.len = (guint32)payload_len;
	rec.rec_header.packet_header.pkt_encap = encap;
	rec.block = NULL;

	frame_data_init(&fdlocal, 1, &rec, 0, 0);

	tvb = tvb_new_real_data(payload, (guint)payload_len, (gint)payload_len);

	/* Drive the real dissection engine -- this walks
	 * epan_dissect_run -> dissect_record -> call_dissector_with_data ->
	 * call_dissector_work -> ... into whatever dissector the chosen encap
	 * and payload select, reaching NUL-terminated-string reads
	 * (tvb_get_utf_8_stringz -> get_utf_8_string) along branches the
	 * WSP/urlencoded PoC never exercises. */
	epan_dissect_run(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec, tvb, &fdlocal, NULL);

	epan_dissect_reset(fuzz_edt);
	frame_data_destroy(&fdlocal);
	tvb_free(tvb);

	return 0;
}
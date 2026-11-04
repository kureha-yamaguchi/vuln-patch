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

#include <stdint.h>
#include <stddef.h>

/* encap values (unused by real wiretap encapsulations) routed to our handles */
#define ENCAP_UDP   ((int)G_MAXINT16)
#define ENCAP_WSP   ((int)G_MAXINT16 - 1)
#define ENCAP_HTTP  ((int)G_MAXINT16 - 2)

static epan_t *fuzz_epan;
static epan_dissect_t *fuzz_edt;
static int have_udp, have_wsp, have_http;

static void
fz_cmdarg_err(const char *msg_format, va_list ap)
{
	fprintf(stderr, "fuzzshark-wsp: ");
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static void
fz_cmdarg_err_cont(const char *msg_format, va_list ap)
{
	vfprintf(stderr, msg_format, ap);
	fprintf(stderr, "\n");
}

static int
fz_pref_set(const char *name, const char *value)
{
	char pref[4096];
	char *errmsg = NULL;
	prefs_set_pref_e ret;

	snprintf(pref, sizeof(pref), "%s:%s", name, value);
	ret = prefs_set_pref(pref, &errmsg);
	g_free(errmsg);
	return (ret == PREFS_SET_OK);
}

static const nstime_t *
fz_get_frame_ts(struct packet_provider_data *prov _U_, guint32 frame_num _U_)
{
	static nstime_t empty;
	return &empty;
}

static epan_t *
fz_epan_new(void)
{
	static const struct packet_provider_funcs funcs = {
		fz_get_frame_ts,
		NULL,
		NULL,
		NULL
	};
	return epan_new(NULL, &funcs);
}

static dissector_handle_t
get_dissector_handle(const char *table, const char *target)
{
	dissector_handle_t fuzz_handle = NULL;

	if (table != NULL && target != NULL) {
		dissector_table_t t = find_dissector_table(table);
		GSList *handle_list = t ? dissector_table_get_dissector_handles(t) : NULL;
		while (handle_list) {
			dissector_handle_t handle = (dissector_handle_t) handle_list->data;
			const char *fn = proto_get_protocol_filter_name(dissector_handle_get_protocol_index(handle));
			if (fn && !strcmp(fn, target))
				fuzz_handle = handle;
			handle_list = handle_list->next;
		}
	}
	if (fuzz_handle == NULL && target != NULL)
		fuzz_handle = find_dissector(target);
	return fuzz_handle;
}

int
LLVMFuzzerInitialize(int *argc _U_, char ***argv)
{
	static const struct report_message_routines fz_report_routines = {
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
	const char *argv0 = (argv && *argv && (*argv)[0]) ? (*argv)[0] : "fuzzshark";
	dissector_handle_t h;

	setenv("WIRESHARK_DEBUG_WMEM_OVERRIDE", "simple", 0);
	setenv("G_SLICE", "always-malloc", 0);

	cmdarg_err_init(fz_cmdarg_err, fz_cmdarg_err_cont);
	ws_log_init("fuzzshark", vcmdarg_err);

	init_process_policies();

	configuration_init_error = configuration_init(argv0, NULL);
	if (configuration_init_error != NULL) {
		fprintf(stderr, "fuzzshark: %s\n", configuration_init_error);
		g_free(configuration_init_error);
	}

	init_report_message("fuzzshark", &fz_report_routines);

	timestamp_set_type(TS_RELATIVE);
	timestamp_set_precision(TS_PREC_AUTO);
	timestamp_set_seconds_type(TS_SECONDS_DEFAULT);

	wtap_init(TRUE);

	if (!epan_init(NULL, NULL, FALSE))
		return 0;

	(void) epan_load_settings();

	fz_pref_set("ip.defragment", "FALSE");
	fz_pref_set("ipv6.defragment", "FALSE");
	fz_pref_set("wlan.defragment", "FALSE");
	fz_pref_set("tcp.desegment_tcp_streams", "FALSE");
	prefs_apply_all();

	/* Anchor: same as the reference udp target (ip.proto -> udp). */
	h = get_dissector_handle("ip.proto", "udp");
	if (h) {
		dissector_add_uint("wtap_encap", (guint32)ENCAP_UDP, h);
		have_udp = 1;
	}
	/* Sibling route 1: WSP connectionless directly (skipping UDP). */
	h = find_dissector("wsp-cl");
	if (h) {
		dissector_add_uint("wtap_encap", (guint32)ENCAP_WSP, h);
		have_wsp = 1;
	}
	/* Sibling route 2: HTTP with a form-urlencoded body (media_type via HTTP). */
	h = find_dissector("http");
	if (h) {
		dissector_add_uint("wtap_encap", (guint32)ENCAP_HTTP, h);
		have_http = 1;
	}

	fuzz_epan = fz_epan_new();
	fuzz_edt = epan_dissect_new(fuzz_epan, TRUE, FALSE);
	return 0;
}

static void
run_frame(const guint8 *buf, guint32 len, int encap)
{
	static guint32 framenum = 0;
	wtap_rec rec;
	frame_data fdlocal;

	memset(&rec, 0, sizeof(rec));
	rec.rec_type = REC_TYPE_PACKET;
	rec.rec_header.packet_header.caplen = len;
	rec.rec_header.packet_header.len = len;
	rec.rec_header.packet_header.pkt_encap = encap;
	rec.presence_flags = WTAP_HAS_TS | WTAP_HAS_CAP_LEN;

	frame_data_init(&fdlocal, ++framenum, &rec, 0, 0);
	epan_dissect_run_with_taps(fuzz_edt, WTAP_FILE_TYPE_SUBTYPE_UNKNOWN, &rec,
	                           tvb_new_real_data(buf, len, len), &fdlocal, NULL);
	frame_data_destroy(&fdlocal);
	epan_dissect_reset(fuzz_edt);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (fuzz_edt == NULL || data == NULL || size == 0 || size > 0x10000)
		return 0;

	/* Route 1: the UDP payload straight into WSP (connectionless). */
	if (have_wsp && size > 8)
		run_frame((const guint8 *)data + 8, (guint32)(size - 8), ENCAP_WSP);

	/* Route 2: same bytes as the body of an HTTP form-urlencoded POST. */
	if (have_http) {
		char *hdr = g_strdup_printf(
			"POST /f HTTP/1.1\r\n"
			"Host: a\r\n"
			"Content-Type: application/x-www-form-urlencoded\r\n"
			"Content-Length: %u\r\n\r\n", (unsigned)size);
		size_t hl = strlen(hdr);
		guint8 *buf = (guint8 *)g_malloc(hl + size);
		memcpy(buf, hdr, hl);
		memcpy(buf + hl, data, size);
		run_frame(buf, (guint32)(hl + size), ENCAP_HTTP);
		g_free(buf);
		g_free(hdr);
	}

	/* Anchor: reference mapping, whole input as a UDP datagram. */
	if (have_udp)
		run_frame((const guint8 *)data, (guint32)size, ENCAP_UDP);

	return 0;
}